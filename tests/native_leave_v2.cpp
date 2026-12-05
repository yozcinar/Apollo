#include <atomic>
#include <barrier>
#include <future>
#include <iostream>
#include <stdexcept>
#include <vector>
#include "src/luma_leave_protocol.h"
#include "src/luma_session_fence.h"
#include "src/luma_stream_drain.h"

using namespace luma::leave_v2;
using namespace std::chrono_literals;
static int checks=0;
static void check(bool condition,const std::string& name){
  if(!condition)throw std::runtime_error(name);
  ++checks;std::cout<<"PASS Leave native: "<<name<<'\n';
}
static const intent target{"01234567-89ab-cdef-0123-456789abcdef",
  "ABCDEFAB-1234-4321-9999-ABCDEFABCDEF","FEDCBAFE-1234-4321-9999-FEDCBAFEDCBA",std::string(32,'d'),"owner"};
static observation active(){return {target.session,target.app,target.owner,target.lease,false,true,true,false};}
static void protocol_checks(){
  json body={{"schemaVersion",2},{"operationID",target.operation},{"sessionID",target.session},
    {"appUUID",target.app},{"displayLeaseID",target.lease},{"engineCertificateFingerprint",std::string(64,'b')}};
  const auto parsed=parse_request(body.dump());
  check(parsed.scope.session==target.session&&parsed.scope.app==target.app&&parsed.scope.owner.empty(),"native UUID spelling preserved; owner never supplied by request");
  check(parsed.scope.operation==target.operation&&parsed.scope.lease==target.lease&&parsed.fingerprint==std::string(64,'b'),"exact immutable intent and fingerprint parsed");
  auto rejected=[&](const std::string& raw,const std::string& name){bool bad=false;try{(void)parse_request(raw);}catch(...){bad=true;}check(bad,name);};
  for(const auto& key:{"operationID","sessionID","appUUID","displayLeaseID","engineCertificateFingerprint"}){
    auto missing=body;missing.erase(key);rejected(missing.dump(),std::string("missing ")+key);
    auto invalid=body;invalid[key]="invalid";rejected(invalid.dump(),std::string("malformed ")+key);
  }
  for(const auto& value:{json(1),json(2.0),json(true),json("2")}){auto invalid=body;invalid["schemaVersion"]=value;rejected(invalid.dump(),"noncanonical schema rejected");}
  for(const auto& key:{"force","action","ownerClientID"}){auto invalid=body;invalid[key]="force";rejected(invalid.dump(),std::string("forbidden ")+key);}
  auto uppercase=body;uppercase["operationID"]="ABCDEFAB-1234-4321-9999-ABCDEFABCDEF";rejected(uppercase.dump(),"operation UUID must be canonical");
  uppercase=body;uppercase["displayLeaseID"]=std::string(32,'D');rejected(uppercase.dump(),"lease token must be lowercase");
  auto duplicate=body.dump();duplicate.insert(1,"\"schemaVersion\":2,");rejected(duplicate,"duplicate keys rejected");
  rejected(std::string(4097,' '),"oversized body rejected");
  const auto success=reply(target,{"left",true,false});
  check(success.size()==8&&success["operationID"]==target.operation&&success["sessionID"]==target.session&&success["appUUID"]==target.app&&success["displayLeaseID"]==target.lease,"reply echoes every exact scope field");
  check(success["streamStopped"]==true&&success["displayRestored"]==false,"terminal leave and pending display recovery are independent");
  const auto error=reply(target,failure("operationChanged"));check(error.size()==2&&error["schemaVersion"]==2&&error["errorCode"]=="operationChanged","native failures use existing schema2 error form");
}
static void admission_checks(){
  check(admit(target,active()).outcome=="reserved","exact active owner/session/app/lease admitted");
  for(const auto& field:{"session","app","owner","lease","display"}){
    auto view=active();if(std::string(field)=="session")view.session="successor";
    if(std::string(field)=="app")view.app="other";if(std::string(field)=="owner")view.owner="foreign";
    if(std::string(field)=="lease")view.lease=std::string(32,'e');if(std::string(field)=="display")view.exact_display=false;
    const auto result=admit(target,view);check(result.outcome==(std::string(field)=="owner"?"notOwner":"changed")&&!result.stream_stopped,std::string("no effects for changed ")+field);
  }
  auto busy=active();busy.busy=true;check(admit(target,busy).outcome=="busy"&&!admit(target,busy).stream_stopped,"closing, preparing, recovery or start reservation is nonterminal busy");
  observation empty;check(admit(target,empty).outcome=="inactive"&&admit(target,empty).stream_stopped&&!admit(target,empty).display_restored,"authoritative full idle is conservative inactive");
  empty.has_peers=true;check(admit(target,empty).outcome=="changed","in-flight peer or drain prevents inactive");
  empty={};empty.lease=target.lease;check(admit(target,empty).outcome=="changed","residual old guardian lease prevents inactive");
  empty={};empty.busy=true;check(admit(target,empty).outcome=="busy","empty current with reservation is not inactive");
  empty={};empty.exact_restoration=true;check(admit(target,empty).display_restored,"only exact restoration receipt attests display");
  auto restored=active();restored.lease.clear();check(admit(target,restored).outcome=="changed","missing lease without exact receipt cannot select current owner");
  restored.exact_restoration=true;check(admit(target,restored).outcome=="reserved","exact restored lease can retire unchanged session");
  restored.lease=std::string(32,'e');check(admit(target,restored).outcome=="changed","historical receipt cannot select same-session successor lease");
  const luma::display_owner old{target.session,target.app,target.owner,"stream-1"},successor{target.session,target.app,target.owner,"stream-2"};
  restored=active();restored.lease.clear();restored.exact_restoration=(old==successor);
  check(admit(target,restored).outcome=="changed","old restored lease cannot retire same-session successor after its new lease restores");
}
static void receipt_checks(){
  receipts store;
  std::barrier ready(9);std::vector<std::future<receipts::attempt>> attempts;
  for(int i=0;i<8;++i)attempts.emplace_back(std::async(std::launch::async,[&]{ready.arrive_and_wait();return store.begin(target);}));
  ready.arrive_and_wait();int acquired=0,busy=0;for(auto& task:attempts){auto value=task.get();acquired+=value.acquired;busy+=!value.acquired&&value.reply.outcome=="busy";}
  check(acquired==1&&busy==7,"concurrent identical operation has exactly one executor");
  auto changed=target;changed.lease=std::string(32,'e');check(store.begin(changed).reply.error=="operationChanged","operation scope immutable while executing");
  store.complete(target,{});check(store.begin(target).acquired,"busy may retry identical operation");
  store.complete(target,failure("cleanupFailed"));check(store.begin(target).acquired,"error may retry identical operation");
  store.complete(target,{"left",true,false});auto replay=store.begin(target);
  check(!replay.acquired&&replay.reply.outcome=="left"&&replay.reply.stream_stopped&&!replay.reply.display_restored,"lost acknowledgement replays exact terminal receipt");
  store.complete(target,{"inactive",true,true});replay=store.begin(target);
  check(replay.reply.outcome=="left"&&!replay.reply.display_restored,"terminal receipt cannot be rewritten from successor restoration");
  check(store.begin(changed).reply.error=="operationChanged","operation scope immutable after completion");
  auto foreign=target;foreign.owner="foreign";check(store.begin(foreign).acquired,"receipt lookup is scoped to authenticated owner");
  receipts full;std::vector<intent> scopes;
  for(std::size_t i=0;i<receipts::capacity;++i){auto scope=target;scope.operation=std::to_string(i);scopes.push_back(scope);if(!full.begin(scope).acquired)throw std::runtime_error("capacity setup");}
  auto overflow=target;overflow.operation="overflow";check(full.begin(overflow).reply.error=="limit"&&full.size()==receipts::capacity,"bounded store never evicts executing entries");
  full.complete(scopes.front(),{});check(full.begin(overflow).acquired&&full.size()==receipts::capacity,"only nonexecuting oldest receipt may be evicted");
  check(!full.begin(scopes.back()).acquired&&full.begin(scopes.back()).reply.outcome=="busy","eviction retains active execution owner");
  receipts restarted;check(restarted.begin(target).acquired&&admit(target,observation{"successor",target.app,target.owner,std::string(32,'e'),false,true,true,false}).outcome=="changed","restart has no fabricated receipt for successor");
}
struct Effects {
  std::recursive_mutex lifecycle;std::vector<std::string> calls;
  result admission{"reserved"};bool stop_ok=true,signal_ok=true,detach_ok=true,display_ok=false;
  std::string throwing;
  result reserve(){calls.push_back("reserve");return admission;}
  void step(const std::string& name){calls.push_back(name);if(throwing==name)throw std::runtime_error(name);}
  bool stop_streams(){step("stop");auto unlocked=std::async(std::launch::async,[&]{if(!lifecycle.try_lock())return false;lifecycle.unlock();return true;});if(!unlocked.get())throw std::runtime_error("locked stop");return stop_ok;}
  bool request_restore(){step("signal");return signal_ok;}
  bool detach(){step("detach");return detach_ok;}
  bool restored(){step("receipt");return display_ok;}
  void release_fence(){calls.push_back("release");}
};
static void worker_checks(){
  Effects effect;const auto value=execute(effect);
  check(value.outcome=="left"&&value.stream_stopped&&!value.display_restored,"worker terminates stream while preserving pending display");
  check(effect.calls==std::vector<std::string>{"reserve","stop","signal","detach","receipt","release"},"ordered worker needs no game-close or force effect");
  for(const auto& outcome:{"changed","notOwner","busy","inactive"}){Effects denied;denied.admission={outcome,std::string(outcome)=="inactive",false};const auto result=execute(denied);check(result.outcome==outcome&&denied.calls==std::vector<std::string>{"reserve"},std::string(outcome)+" returns before mutation");}
  for(const auto& stage:{"stop","signal","detach"}){
    Effects failed;if(std::string(stage)=="stop")failed.stop_ok=false;if(std::string(stage)=="signal")failed.signal_ok=false;if(std::string(stage)=="detach")failed.detach_ok=false;
    auto result=execute(failed);check(!result.error.empty()&&!result.stream_stopped&&failed.calls.back()=="release",std::string("failed ")+stage+" cannot acknowledge success and releases fence");
    Effects exception;exception.throwing=stage;result=execute(exception);check(result.error=="nativeUnavailable"&&exception.calls.back()=="release",std::string("exception in ")+stage+" releases fence");
  }
}
static void fence_and_drain_checks(){
  luma::session_fence fence;const luma::display_owner old{target.session,target.app,target.owner,"stream"};
  fence.opened({target.session,target.app,"1","Game",target.owner});
  check(fence.stream_admissible(old),"exact existing stream may start");
  auto foreign=old;foreign.client="other";check(!fence.stream_admissible(foreign),"foreign pending handshake rejected");
  fence.preparing_display=true;check(!fence.stream_admissible(old),"display preparation blocks handshake");fence.preparing_display=false;
  check(fence.begin_owned_end(target.operation,target.session,target.app,target.owner)==luma::end_result::started,"leave acquires owned fence");
  check(!fence.stream_admissible(old)&&!fence.stream_admissible({}),"leave blocks both owned and input-only insertion");
  fence.cleared();fence.finish_owned_end(target.operation,target.session,target.owner);
  check(!fence.stream_admissible(old)&&fence.close_recovery_pending,"drained old handshake cannot restart while old guardian still owns display");
  fence.close_display_restored(target.session,target.owner);
  check(!fence.stream_admissible(old)&&fence.stream_admissible({}),"retired owned handshake cannot become unrelated input-only stream");
  fence.opened({"successor",target.app,"1","Game",target.owner});check(!fence.stream_admissible(old),"old handshake cannot attach to successor");

  // Reproduce the insertion-before-start race deterministically. The actual
  // production lifecycle fence surrounds insertion through definitive start.
  luma::session_fence admission;admission.opened({target.session,target.app,"1","Game",target.owner});
  std::promise<void> inserted,finish_start;auto may_finish=finish_start.get_future();
  bool started=false;auto handshake=std::async(std::launch::async,[&]{std::lock_guard lock(admission.mutex);if(!admission.stream_admissible(old))return false;inserted.set_value();may_finish.wait();started=true;return true;});
  inserted.get_future().wait();
  const bool blocked=!admission.mutex.try_lock();if(!blocked)admission.mutex.unlock();
  finish_start.set_value();const auto admitted=handshake.get();
  check(blocked,"leave cannot drain a half-started slot while admission lock held");
  check(admitted&&started,"admitted slot completes start before retirement can acquire fence");
  check(admission.begin_owned_end(target.operation,target.session,target.app,target.owner)==luma::end_result::started&&!admission.stream_admissible(old),"subsequent leave excludes every delayed repeat handshake");

  luma::stream_drains drains;check(!drains.pending()&&drains.await(0ms),"no slots and no drains is idle");
  drains.begin();check(drains.pending()&&!drains.await(1ms),"removed slots still count while prior join owns them");
  drains.begin();drains.finish(true);check(drains.pending()&&!drains.await(1ms),"current terminate completion cannot hide earlier concurrent drain");
  drains.finish(true);check(!drains.pending()&&drains.await(0ms),"post-terminate wait succeeds only after every join completes");
  drains.begin();drains.finish(false);check(drains.pending()&&!drains.await(0ms),"failed join leaves truthful unknown state until restart");
  observation empty;empty.has_peers=drains.pending();check(admit(target,empty).outcome=="changed","failed or active prior drain prevents inactive success");
}
int main(){try{protocol_checks();admission_checks();receipt_checks();worker_checks();fence_and_drain_checks();std::cout<<"PASS "<<checks<<" native leave checks\n";return 0;}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
