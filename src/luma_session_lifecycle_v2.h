#pragma once
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
#include <condition_variable>
#include <deque>
#include <map>
#include <mutex>
#include <thread>
#include <set>
#include "process.h"
#include "nvhttp.h"
#include "rtsp.h"
#include "stream.h"
#include "luma_display_guard.h"
#include "luma_driver_gate.h"
#include "luma_close_order.h"
#include "luma_observation_policy.h"
#include "luma_close_worker.h"
#include "luma_close_store.h"
#include "uuid.h"
namespace luma::lifecycle {
using json=nlohmann::json;
struct game {std::string uuid,name,origin,app_type;std::vector<game_process::identity> processes;};
struct snapshot {bool valid=false;std::uint64_t revision=0;std::vector<game> games;};
inline std::mutex snapshot_mutex;
inline snapshot observed;
inline const std::string epoch=start_intent::lower_uuid(uuid_util::uuid_t::generate().string());
inline std::string signature;
inline std::string safe_label(std::string label){if(label.size()>128)label.resize(128);while(!label.empty()&&((unsigned char)label.back()&0xc0)==0x80)label.pop_back();if(!label.empty()&&(unsigned char)label.back()>=0xc0)label.pop_back();for(char&c:label)if((unsigned char)c<32||c==127)c=' ';return label;}
inline snapshot refresh(){
 std::lock_guard lock(snapshot_mutex);snapshot next;next.valid=true;std::string next_signature;
 try {
  wchar_t module[32768]{};GetModuleFileNameW(nullptr,module,32768);auto file=std::filesystem::path(module).parent_path()/L"config"/L"game-executable-identities.json";
  if(!std::filesystem::exists(file)||std::filesystem::file_size(file)>1024*1024)throw std::runtime_error("Missing identity catalog");
  std::ifstream input(file);auto data=json::parse(input);
  if(!data.value("valid",true)||data.value("version",0)!=1||!data.at("games").is_array()||data.at("games").size()>512)throw std::runtime_error("Invalid identity catalog");
  std::map<std::string,std::string> names;
  {std::lock_guard lifecycle(proc::managed_session.mutex);for(const auto&a:proc::proc.get_apps())names[a.uuid]=safe_label(a.name);}
  std::set<std::string> seen;std::map<std::pair<DWORD,unsigned long long>,std::string> process_owners;
  for(const auto&row:data.at("games")){
   const auto uuid=row.at("appUUID").get<std::string>();if(!start_intent::native_uuid(uuid)||!seen.insert(uuid).second)throw std::runtime_error("Ambiguous game UUID");
   std::vector<std::wstring> paths;const auto&executables=row.at("executables");if(!executables.is_array()||executables.size()>32)throw std::runtime_error("Invalid process paths");
   for(const auto&value:executables){auto path=std::filesystem::u8path(value.get<std::string>());if(!path.is_absolute())throw std::runtime_error("Non-absolute process identity");paths.push_back(path.wstring());}
   const auto current=game_process::observe(paths);if(!current.valid)next.valid=false;
   for(const auto&id:current.games){const auto identity=std::make_pair(id.pid,id.created);auto prior=process_owners.find(identity);if(prior!=process_owners.end()&&prior->second!=uuid)throw std::runtime_error("Ambiguous process assignment");process_owners[identity]=uuid;next_signature+=uuid+":"+std::to_string(id.pid)+":"+std::to_string(id.created)+";";}
   if(!current.games.empty()){
    const auto origin=row.value("origin",std::string("unknown")),app_type=row.value("appType",std::string("unknown"));
    if((origin!="manual"&&origin!="steam"&&origin!="unknown")||app_type.empty()||app_type.size()>32||app_type.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")!=std::string::npos)throw std::runtime_error("Invalid catalog provenance");
    next.games.push_back({uuid,names.count(uuid)?names[uuid]:"Game",origin,app_type,current.games});
   }
  }
 }catch(...){next.valid=false;}
 next_signature+=(next.valid?"valid":"unknown");
 if(next_signature!=signature){if(observed.revision==UINT64_MAX){next.valid=false;return next;}++observed.revision;signature=next_signature;}
 next.revision=observed.revision;
 // Unknown observation never destroys the last known target identities.
 next.games=observation_policy::retain(next.valid,next.games,observed.games);
 observed=next;return next;
}
inline json snapshot_json(const std::string&fingerprint){
 if(!nvhttp::managed_start_owner(fingerprint,false))return {{"schemaVersion",2},{"errorCode","unauthorized"}};
 const auto state=refresh();json games=json::array();
 DWORD foreground_pid=0;GetWindowThreadProcessId(GetForegroundWindow(),&foreground_pid);
 if(state.valid)for(const auto&g:state.games){unsigned long long started=0;for(const auto&p:g.processes)started=std::max(started,p.created);const auto unix_ms=started>116444736000000000ULL?(started-116444736000000000ULL)/10000:0;
  const bool active=std::any_of(g.processes.begin(),g.processes.end(),[&](const auto&p){return p.pid==foreground_pid;});
  games.push_back({{"gameUUID",g.uuid},{"name",g.name},{"startedAt",unix_ms},{"active",active},{"origin",g.origin},{"appType",g.app_type}});}
 json response={{"schemaVersion",2},{"bootID",epoch},{"observationEpoch",epoch},{"revision",state.revision},{"valid",state.valid},{"reason",state.valid?"ready":"unknown"},{"games",games}};
 if(state.games.size()>64||response.dump().size()>7000){response["valid"]=false;response["reason"]="unknown";response["games"]=json::array();}return response;
}
struct pinned_process {HANDLE handle=nullptr;~pinned_process(){if(handle)CloseHandle(handle);}};
struct operation {std::string id,owner,session,target,lease,request_signature;std::vector<game_process::identity> processes;std::vector<std::shared_ptr<pinned_process>> pinned;display_owner display;std::shared_ptr<void> held;json value;bool force=false;std::atomic<bool> restored{false};unsigned long long generation=0;};
class close_service {
 std::mutex mutex;std::condition_variable wake;std::deque<std::shared_ptr<operation>> queue;std::map<std::string,std::shared_ptr<operation>> records;std::map<std::string,std::pair<std::string,json>> terminal;std::deque<std::string> terminal_order;bool stopping=false;std::thread worker;
 void update(const std::shared_ptr<operation>&op,const std::string&state,const std::string&error="none"){std::lock_guard lock(mutex);op->value["state"]=state;op->value["errorCode"]=error;}
 void run(const std::shared_ptr<operation>&op){
  struct effects {
   close_service&service;const std::shared_ptr<operation>&op;
   bool stop_streams(){
    if(op->force){std::lock_guard lock(proc::managed_session.mutex);return luma::display_guard::active_token.empty()&&proc::managed_session.begin_detached_force(op->id,op->session,op->owner,op->generation);}
    if(!rtsp_stream::prepare_close(op->display))return false;
    rtsp_stream::terminate_sessions();{std::lock_guard lock(service.mutex);op->value["streamStopped"]=true;}return true;
   }
   bool restore_display(){
    if(op->force)return true;
    if(op->restored.load()){std::lock_guard lock(proc::managed_session.mutex);auto state=proc::managed_session.snapshot();return op->display.session_matches(state.session,state.app,state.owner)&&display_guard::active_token.empty();}
    std::shared_ptr<display_guard::release_ticket>ticket;
    {std::lock_guard lock(proc::managed_session.mutex);auto state=proc::managed_session.snapshot();if(!op->display.session_matches(state.session,state.app,state.owner)||display_guard::active_token!=op->lease)return false;ticket=display_guard::pending_release();(void)proc::proc.release_display(op->display);}
    display_guard::await_release(ticket,6000);
    {std::lock_guard lock(proc::managed_session.mutex);auto state=proc::managed_session.snapshot();if(!op->display.session_matches(state.session,state.app,state.owner)||!ticket||ticket->token!=op->lease||ticket->owner!=op->display||!proc::proc.release_display(op->display))return false;}
    op->restored.store(true);{std::lock_guard lock(service.mutex);op->value["displayRestored"]=true;}return true;
   }
   bool detach(){if(op->force)return true;std::lock_guard lock(proc::managed_session.mutex);op->held=proc::proc.detach_closed_session(op->display);return bool(op->held);}
   bool request_close(){
    for(std::size_t i=0;i<op->processes.size();i++){
     const auto&identity=op->processes[i];const auto&pin=op->pinned[i];auto state=WaitForSingleObject(pin->handle,0);if(state==WAIT_OBJECT_0)continue;if(state!=WAIT_TIMEOUT)return false;
     if(op->force){auto process=game_process::checked(identity,PROCESS_TERMINATE);if(!process)return false;const bool okay=TerminateProcess(process,1);CloseHandle(process);if(!okay)return false;}
     else{game_process::windows windows{identity.pid,{}};EnumWindows(game_process::window_callback,(LPARAM)&windows);
      for(auto window:windows.values){auto checked=game_process::checked(identity,0);if(!checked){if(WaitForSingleObject(pin->handle,0)!=WAIT_OBJECT_0)return false;break;}DWORD actual=0;GetWindowThreadProcessId(window,&actual);const bool okay=actual!=identity.pid||WaitForSingleObject(pin->handle,0)!=WAIT_TIMEOUT||PostMessageW(window,WM_CLOSE,0,0);CloseHandle(checked);if(!okay)return false;}
     }
    }return true;
   }
   close_worker::result wait_close(){std::vector<HANDLE>handles;for(const auto&pin:op->pinned)handles.push_back(pin->handle);const auto observed=game_process::wait_for_exit(handles,5000);return observed==game_process::exit_observation::stopped?close_worker::result::stopped:observed==game_process::exit_observation::running?close_worker::result::needs_force:close_worker::result::failed;}
   void release_fence(){proc::managed_session.finish_owned_end(op->id,op->session,op->owner);}
   void complete(close_worker::result state,const char*error){service.update(op,state==close_worker::result::stopped?"stopped":state==close_worker::result::needs_force?"needsForce":"failed",error);if(state==close_worker::result::stopped)op->held.reset();}
  } callbacks{*this,op};close_worker::run(callbacks);
 }
 void reconcile_locked(){
  close_store::reconcile(records,terminal,terminal_order,[](const operation&op){std::vector<HANDLE>handles;for(const auto&pin:op.pinned)handles.push_back(pin->handle);return !handles.empty()&&game_process::wait_for_exit(handles,0)==game_process::exit_observation::stopped;});
 }

 public:
 close_service():worker([this]{for(;;){std::shared_ptr<operation>op;{std::unique_lock lock(mutex);wake.wait(lock,[&]{return stopping||!queue.empty();});if(stopping&&queue.empty())return;op=queue.front();queue.pop_front();}run(op);}}){}
 ~close_service(){{std::lock_guard lock(mutex);stopping=true;}wake.notify_one();worker.join();}
 json action(const json&request,bool begin){
  const auto fingerprint=request.at("engineCertificateFingerprint").get<std::string>();auto owner=nvhttp::managed_start_owner(fingerprint,true);
  const auto id=request.at("operationID").get<std::string>();
  if(!owner)return {{"schemaVersion",2},{"errorCode","unauthorized"}};
  if(!start_intent::canonical_uuid(id))throw std::invalid_argument("Invalid operation");
  const auto key=*owner+id;
  if(!begin){std::lock_guard lock(mutex);reconcile_locked();auto it=records.find(key);return it==records.end()?(terminal.count(key)?terminal.at(key).second:json{{"schemaVersion",2},{"operationID",id},{"outcome","unknown"},{"state","unknown"},{"streamStopped",false},{"displayRestored",false}}):it->second->value;}
  const auto action=request.at("action").get<std::string>();if(action!="graceful"&&action!="force")throw std::invalid_argument("Invalid close action");
  const auto signature=request.dump();
  {
   std::lock_guard lock(mutex);reconcile_locked();
   if(auto old=terminal.find(key);old!=terminal.end()){auto normalized=request;normalized["action"]="graceful";if(signature!=old->second.first&&normalized.dump()!=old->second.first)return {{"schemaVersion",2},{"errorCode","operationChanged"}};return old->second.second;}
   auto existing=records.find(key);
   if(existing!=records.end()){
    auto op=existing->second;
    if(action=="force"&&op->value["state"]=="needsForce"){
     {std::lock_guard lifecycle(proc::managed_session.mutex);if(proc::managed_session.relationship_generation!=op->generation||!proc::managed_session.snapshot().session.empty()||!display_guard::active_token.empty())return {{"schemaVersion",2},{"errorCode","sessionChanged"}};}
     auto normalized=request;normalized["action"]="graceful";
     if(op->request_signature!=normalized.dump())return {{"schemaVersion",2},{"errorCode","operationChanged"}};
     // Explicit force retries only identities captured by this operation.
     for(std::size_t i=0;i<op->processes.size();i++){if(WaitForSingleObject(op->pinned[i]->handle,0)==WAIT_OBJECT_0)continue;auto checked=game_process::checked(op->processes[i],PROCESS_TERMINATE);if(!checked)return {{"schemaVersion",2},{"errorCode","identityChanged"}};CloseHandle(checked);}
     op->force=true;op->value["state"]="accepted";queue.push_back(op);wake.notify_one();return op->value;
    }
    if(action=="graceful"&&op->value["state"]=="failed"&&!op->force&&op->request_signature==signature){
     std::lock_guard lifecycle(proc::managed_session.mutex);auto state=proc::managed_session.snapshot();
     if(!op->display.session_matches(state.session,state.app,state.owner)||(display_guard::active_token!=op->lease&&!(op->restored.load()&&display_guard::active_token.empty()))||proc::managed_session.begin_owned_end(id,state.session,state.app,state.owner)!=end_result::started)return {{"schemaVersion",2},{"errorCode","sessionChanged"}};
     op->value["state"]="accepted";op->value["errorCode"]="none";queue.push_back(op);wake.notify_one();return op->value;
    }
    if(op->request_signature!=signature){auto normalized=request;normalized["action"]="graceful";if(!op->force||normalized.dump()!=op->request_signature)return {{"schemaVersion",2},{"errorCode","operationChanged"}};}
    return op->value;
   }
   if(action=="force")return {{"schemaVersion",2},{"errorCode","missingTarget"}};
   if(records.size()>=32)return {{"schemaVersion",2},{"errorCode","limit"}};
  }
  if(request.at("observationEpoch")!=epoch)return {{"schemaVersion",2},{"errorCode","revisionChanged"}};
  const auto current=refresh();if(!current.valid)return {{"schemaVersion",2},{"errorCode","unknown"}};
  if(!request.at("expectedRevision").is_number_unsigned()||!close_order::same_snapshot(request.at("observationEpoch").get<std::string>(),epoch,request.at("expectedRevision").get<std::uint64_t>(),current.revision,current.valid))return {{"schemaVersion",2},{"errorCode","revisionChanged"}};
  const auto target=request.at("gameUUID").get<std::string>();const game* selected=nullptr;
  for(const auto&g:current.games)if(g.uuid==target){if(selected)return {{"schemaVersion",2},{"errorCode","ambiguousTarget"}};selected=&g;}
  if(!selected)return {{"schemaVersion",2},{"errorCode","missingTarget"}};
  auto op=std::make_shared<operation>();op->id=id;op->owner=*owner;op->session=request.at("sessionID").get<std::string>();op->target=target;op->lease=request.at("displayLeaseID").get<std::string>();op->processes=selected->processes;op->request_signature=signature;
  {
   std::lock_guard lifecycle(proc::managed_session.mutex);auto state=proc::managed_session.snapshot();
   if(!close_order::same_scope(op->session,op->owner,op->lease,state.session,state.owner,display_guard::active_token)||!display_guard::token_valid(op->lease)||!display_guard::active_owner.session_matches(state.session,state.app,state.owner))return {{"schemaVersion",2},{"errorCode","sessionChanged"}};
   for(const auto&identity:op->processes){auto checked=game_process::checked(identity,0);if(!checked)return {{"schemaVersion",2},{"errorCode","identityChanged"}};auto pin=std::make_shared<pinned_process>();pin->handle=checked;op->pinned.push_back(std::move(pin));}
   if(proc::managed_session.begin_owned_end(id,state.session,state.app,state.owner)!=end_result::started)return {{"schemaVersion",2},{"errorCode","busy"}};
   op->display=display_guard::active_owner;op->generation=proc::managed_session.relationship_generation;
  }
  op->value={{"schemaVersion",2},{"operationID",id},{"outcome","accepted"},{"state","accepted"},{"errorCode","none"},{"streamStopped",false},{"displayRestored",false}};
  json reply;{std::lock_guard lock(mutex);records[key]=op;queue.push_back(op);reply=op->value;}wake.notify_one();return reply;
 }
};
inline close_service& service(){static close_service value;return value;}
}
#endif
