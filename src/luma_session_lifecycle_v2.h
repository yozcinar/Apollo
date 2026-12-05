#pragma once
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
// Win32 RPC headers define uuid_t as a macro. Preserve the caller's macro
// state: this header can be included after Apollo's own uuid_t declaration.
#pragma push_macro("uuid_t")
#include <winsock2.h>
#include <condition_variable>
#include <cstddef>
#include <iphlpapi.h>
#include <shlobj.h>
#pragma pop_macro("uuid_t")
#include <deque>
#include <map>
#include <mutex>
#include <thread>
#include <set>
#include <utility>
#include "process.h"
#include "nvhttp.h"
#include "rtsp.h"
#include "stream.h"
#include "luma_display_guard.h"
#include "luma_driver_gate.h"
#include "luma_close_order.h"
#include "luma_observation_policy.h"
#include "luma_runtime_observation.h"
#include "luma_close_worker.h"
#include "luma_close_store.h"
#include "uuid.h"
namespace luma::lifecycle {
using json=nlohmann::json;
using game=runtime_observation::game<game_process::identity>;
struct snapshot {bool valid=false,complete=false;std::uint64_t revision=0;std::vector<game> games;};
inline std::mutex snapshot_mutex;
inline snapshot observed;
inline const std::string epoch=start_intent::lower_uuid(uuid_util::uuid_t::generate().string());
inline std::string signature;
inline std::string safe_label(std::string label){if(label.size()>128)label.resize(128);while(!label.empty()&&((unsigned char)label.back()&0xc0)==0x80)label.pop_back();if(!label.empty()&&(unsigned char)label.back()>=0xc0)label.pop_back();for(char&c:label)if((unsigned char)c<32||c==127)c=' ';return label;}
inline snapshot refresh(){
 std::lock_guard lock(snapshot_mutex);snapshot next;std::string next_signature;
 try {
  wchar_t module[32768]{};GetModuleFileNameW(nullptr,module,32768);auto file=std::filesystem::path(module).parent_path()/L"config"/L"game-executable-identities.json";
  if(!std::filesystem::exists(file)||std::filesystem::file_size(file)>1024*1024)throw std::runtime_error("Missing identity catalog");
  std::ifstream input(file);auto data=runtime_observation::read_catalog(input);
  const auto catalog=runtime_observation::parse_catalog(data,start_intent::lower_uuid,
   [](const std::string&text){auto path=std::filesystem::u8path(text);return path.is_absolute()?path.lexically_normal().make_preferred().wstring():std::wstring{};},
   [](const std::wstring&a,const std::wstring&b){return CompareStringOrdinal(a.c_str(),-1,b.c_str(),-1,TRUE)==CSTR_LESS_THAN;});
  std::map<std::string,std::string> names;
  {std::lock_guard lifecycle(proc::managed_session.mutex);for(const auto&a:proc::proc.get_apps())names[a.uuid]=safe_label(a.name);}
  auto current=runtime_observation::collect<game_process::identity>(catalog,names,game_process::observe);
  next.valid=current.valid;next.complete=current.complete;next.games=std::move(current.games);next_signature=std::move(current.signature);
 }catch(...){next.valid=false;next.complete=false;}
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
inline std::optional<std::vector<start_intent::tcp_owner_row>> tcp_owner_snapshot() {
 try {
  ULONG size=0;
  if(GetExtendedTcpTable(nullptr,&size,FALSE,AF_INET,TCP_TABLE_OWNER_PID_CONNECTIONS,0)!=ERROR_INSUFFICIENT_BUFFER||
     size<offsetof(MIB_TCPTABLE_OWNER_PID,table)||size>16*1024*1024)return {};
  const ULONG capacity=size;std::vector<std::uint64_t> storage((size+7)/8);
  if(GetExtendedTcpTable(storage.data(),&size,FALSE,AF_INET,TCP_TABLE_OWNER_PID_CONNECTIONS,0)!=NO_ERROR||
     size>capacity||size<offsetof(MIB_TCPTABLE_OWNER_PID,table))return {};
  const auto *table=reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(storage.data());
  if(table->dwNumEntries>(size-static_cast<ULONG>(offsetof(MIB_TCPTABLE_OWNER_PID,table)))/sizeof(MIB_TCPROW_OWNER_PID))return {};
  std::vector<start_intent::tcp_owner_row> rows;rows.reserve(table->dwNumEntries);
  for(DWORD i=0;i<table->dwNumEntries;++i){const auto &row=table->table[i];
   rows.push_back({ntohl(row.dwLocalAddr),ntohl(row.dwRemoteAddr),ntohs(static_cast<std::uint16_t>(row.dwLocalPort)),
                   ntohs(static_cast<std::uint16_t>(row.dwRemotePort)),row.dwOwningPid,row.dwState==MIB_TCP_STATE_ESTAB});}
  return rows;
 }catch(...){return {};}
}
inline bool same_process_user(HANDLE process) {
 try {
  pinned_process theirs,ours;
  if(!OpenProcessToken(process,TOKEN_QUERY,&theirs.handle))return false;
  if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&ours.handle))return false;
  DWORD their_size=0,our_size=0;
  (void)GetTokenInformation(theirs.handle,TokenUser,nullptr,0,&their_size);
  (void)GetTokenInformation(ours.handle,TokenUser,nullptr,0,&our_size);
  if(!their_size||!our_size||their_size>65536||our_size>65536)return false;
  std::vector<std::uint64_t> their_data((their_size+7)/8),our_data((our_size+7)/8);
  if(!GetTokenInformation(theirs.handle,TokenUser,their_data.data(),their_size,&their_size)||
     !GetTokenInformation(ours.handle,TokenUser,our_data.data(),our_size,&our_size))return false;
  auto *their_user=reinterpret_cast<TOKEN_USER*>(their_data.data());auto *our_user=reinterpret_cast<TOKEN_USER*>(our_data.data());
  return IsValidSid(their_user->User.Sid)&&IsValidSid(our_user->User.Sid)&&EqualSid(their_user->User.Sid,our_user->User.Sid);
 }catch(...){return false;}
}
// The expected image is derived by the native Host from its own channel and
// installation root, never from the remotely supplied request payload.
struct existing_host_proof {
 DWORD pid=0;unsigned long long created=0;std::wstring expected_image;std::shared_ptr<pinned_process> pinned;
 existing_host_proof(DWORD p,unsigned long long c,std::wstring image,std::shared_ptr<pinned_process> pin):pid(p),created(c),expected_image(std::move(image)),pinned(std::move(pin)){}
 bool valid() const {
  if(!pinned||!pinned->handle||!pid||!created||expected_image.empty()||
     WaitForSingleObject(pinned->handle,0)!=WAIT_TIMEOUT||GetProcessId(pinned->handle)!=pid)return false;
  DWORD own_session=0,host_session=0;
  return ProcessIdToSessionId(GetCurrentProcessId(),&own_session)&&ProcessIdToSessionId(pid,&host_session)&&
    own_session==host_session&&game_process::creation(pinned->handle)==created&&
    game_process::same_path(game_process::image(pinned->handle),expected_image)&&same_process_user(pinned->handle);
 }
};
inline std::shared_ptr<existing_host_proof> open_existing_host(DWORD pid,const std::wstring &expected_image) {
 try {
  if(!pid||expected_image.empty())return {};
  auto pinned=std::make_shared<pinned_process>();
  pinned->handle=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,pid);
  if(!pinned->handle)return {};
  const auto created=game_process::creation(pinned->handle);if(!created)return {};
  auto proof=std::make_shared<existing_host_proof>(pid,created,expected_image,std::move(pinned));
  return proof->valid()?proof:nullptr;
 }catch(...){return {};}
}
inline std::optional<std::wstring> expected_host_image(std::uint16_t server_port) {
 try {
  const HRESULT init=CoInitializeEx(nullptr,COINIT_MULTITHREADED);
  if(!SUCCEEDED(init)&&init!=RPC_E_CHANGED_MODE)return {};
  struct com_guard {bool owned;~com_guard(){if(owned)CoUninitialize();}} com{SUCCEEDED(init)};
  // FOLDERID_LocalAppData: initialized locally to avoid relying on a separate
  // GUID library; value is the documented Windows known-folder identifier.
  const GUID local_id{0xf1b32785,0x6fba,0x4fcf,{0x9d,0x55,0x7b,0x8e,0x7f,0x15,0x70,0x91}};
  PWSTR raw=nullptr;const HRESULT status=SHGetKnownFolderPath(local_id,0,nullptr,&raw);
  struct path_guard {PWSTR value;~path_guard(){if(value)CoTaskMemFree(value);}} owned{raw};
  if(!SUCCEEDED(status)||!raw||!*raw)return {};
  wchar_t module[32768]{};const DWORD length=GetModuleFileNameW(nullptr,module,32768);
  if(!length||length>=32768)return {};
  const std::filesystem::path native(module);
  const auto host=start_intent::existing_channel_path(std::filesystem::path(raw),native,server_port,game_process::same_path);
  if(!host)return {};
  auto safe=[](std::filesystem::path current){
   for(;;){const auto text=current.wstring();const DWORD flags=GetFileAttributesW(text.c_str());
    if(flags==INVALID_FILE_ATTRIBUTES||(flags&FILE_ATTRIBUTE_REPARSE_POINT))return false;
    const auto parent=current.parent_path();if(parent.empty()||parent==current)break;current=parent;}
   return true;
  };
  if(!safe(native)||!safe(*host))return {};
  return host->wstring();
 }catch(...){return {};}
}
// Inputs are server-observed accepted-socket addresses/ports; expected_image
// is derived by the Host channel, and expected_birth comes only from its
// authenticated local request. No process identifier comes from the Mac.
inline std::shared_ptr<existing_host_proof> bind_existing_host(std::uint32_t client_addr,std::uint32_t server_addr,
 std::uint16_t client_port,std::uint16_t server_port,std::uint64_t expected_birth,const std::wstring &expected_image) {
 if(client_addr!=0x7f000001||server_addr!=0x7f000001||expected_image.empty())return {};
 return start_intent::bind_loopback_lifetime([]{return tcp_owner_snapshot();},
  [&](std::uint32_t pid){return open_existing_host(pid,expected_image);},client_port,server_port,GetCurrentProcessId(),expected_birth);
}
// Retains the server-selected handle and exact observed identity inside the
// existing start reservation. The client never supplies a PID or image path.
struct existing_target_proof final : start_intent::existing_process_proof {
 game_process::identity identity;std::shared_ptr<pinned_process> pinned;std::shared_ptr<existing_host_proof> host;
 existing_target_proof(game_process::identity value,std::shared_ptr<pinned_process> pin,std::shared_ptr<existing_host_proof> owner):identity(std::move(value)),pinned(std::move(pin)),host(std::move(owner)){}
 bool valid() const override {
  if(!host||!host->valid()||!pinned||!pinned->handle||!identity.pid||!identity.created||identity.executable.empty()||
     WaitForSingleObject(pinned->handle,0)!=WAIT_TIMEOUT||GetProcessId(pinned->handle)!=identity.pid)return false;
  DWORD own_session=0,target_session=0;
  return ProcessIdToSessionId(GetCurrentProcessId(),&own_session)&&ProcessIdToSessionId(identity.pid,&target_session)&&
    own_session==target_session&&game_process::creation(pinned->handle)==identity.created&&
    game_process::same_path(game_process::image(pinned->handle),identity.executable);
 }
};
// The observation identifies the game, never a client-provided PID/path.
// The OS handle is reopened and checked before it can enter a reservation.
inline std::shared_ptr<existing_target_proof> pin_observed_target(
 const snapshot &view,const std::string &boot,const std::string &observation_epoch,
 std::uint64_t expected_revision,const std::string &game_uuid,
 std::shared_ptr<existing_host_proof> host) {
 if(boot!=epoch||observation_epoch!=epoch||!host||!host->valid())return {};
 const auto identity=start_intent::select_existing_identity(view.valid,view.revision,expected_revision,view.games,game_uuid);
 if(!identity)return {};
 auto process=game_process::checked(*identity,0);if(!process)return {};
 auto pinned=std::make_shared<pinned_process>();pinned->handle=process;
 auto proof=std::make_shared<existing_target_proof>(*identity,std::move(pinned),std::move(host));
 return proof->valid()?proof:std::shared_ptr<existing_target_proof>{};
}
struct operation {std::string id,owner,session,target,lease,request_signature;std::vector<game_process::identity> processes;std::vector<std::shared_ptr<pinned_process>> pinned;display_owner display;std::shared_ptr<void> held;json value;bool force=false;std::optional<luma::start_intent::journal::release_binding> completion;bool start_completion_queued=false;std::atomic<bool> restored{false};unsigned long long generation=0;};
class close_service {
 std::mutex mutex;std::condition_variable wake;std::deque<std::shared_ptr<operation>> queue;std::map<std::string,std::shared_ptr<operation>> records;std::map<std::string,std::pair<std::string,json>> terminal;std::deque<std::string> terminal_order;bool stopping=false,worker_active=false;std::thread worker;
 void update(const std::shared_ptr<operation>&op,const std::string&state,const std::string&error="none"){std::lock_guard lock(mutex);op->value["state"]=state;op->value["errorCode"]=error;}
 // The binding is immutable before record publication. Queue state is owned
 // by the existing service mutex; this path performs only bounded memory work.
 bool queue_completion_locked(const std::shared_ptr<operation>&op){
  if(!op->completion||op->start_completion_queued)return true;
  if(!nvhttp::queue_completed_start_release(*op->completion,false))return false;
  op->start_completion_queued=true;return true;
 }
 bool queue_completion(const std::shared_ptr<operation>&op){std::lock_guard lock(mutex);return queue_completion_locked(op);}
 void run(const std::shared_ptr<operation>&op){
  struct effects {
   close_service&service;const std::shared_ptr<operation>&op;
   bool stop_streams(){
    if(op->force){std::lock_guard lock(proc::managed_session.mutex);return (luma::display_guard::active_token.empty()||(luma::display_guard::active_token==op->lease&&luma::display_guard::active_owner==op->display))&&proc::managed_session.begin_detached_force(op->id,op->session,op->owner,op->generation);}
    {std::lock_guard lifecycle(proc::managed_session.mutex);
     auto&fence=proc::managed_session;const auto current=fence.snapshot();
     if(fence.relationship_generation!=op->generation||!fence.closing||fence.close_operation!=op->id||fence.closing_session!=op->session||fence.closing_owner!=op->owner||!op->display.session_matches(current.session,current.app,current.owner))return false;
    }
    if(!rtsp_stream::prepare_close(op->display))return false;
    rtsp_stream::terminate_sessions();if(!rtsp_stream::await_drained())return false;
    {std::lock_guard lock(service.mutex);op->value["streamStopped"]=true;}return true;
   }
   bool restore_display(){
    if(op->force||op->restored.load())return op->restored.load();
    if(op->completion&&!display_guard::attach_release_binding(*op->completion))return false;
    {std::lock_guard lock(proc::managed_session.mutex);auto state=proc::managed_session.snapshot();
     if(!op->display.session_matches(state.session,state.app,state.owner)||display_guard::active_token!=op->lease)return false;
     if(!proc::proc.release_display(op->display))return false;}
    op->restored.store(true);{std::lock_guard status(service.mutex);op->value["displayRestored"]=true;}return true;
   }
   void display_restore_pending(){display_guard::log("close display recovery pending; session closure continues session="+op->session+" lease="+op->lease);}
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
   void complete(close_worker::result state,const char*error){
    if(state==close_worker::result::stopped&&op->completion){
     (void)display_guard::attach_release_binding(*op->completion,true,false);
     if(!service.queue_completion(op)){service.update(op,"failed","cleanupFailed");return;}
    }
    service.update(op,state==close_worker::result::stopped?"stopped":state==close_worker::result::needs_force?"needsForce":"failed",error);
    if(state==close_worker::result::stopped)op->held.reset();
   }
  } callbacks{*this,op};close_worker::run(callbacks);
 }
 void reconcile_locked(){
  for(auto&entry:records){auto&op=entry.second;if(!op->restored.load()&&display_guard::released(op->lease,op->display)){op->restored.store(true);op->value["displayRestored"]=true;}}
  for(auto&entry:records){const auto&op=entry.second;
   if(op->completion&&!op->start_completion_queued&&op->restored.load()&&op->value.value("streamStopped",false)){
    std::vector<HANDLE>handles;for(const auto&pin:op->pinned)handles.push_back(pin->handle);
    if(!handles.empty()&&game_process::wait_for_exit(handles,0)==game_process::exit_observation::stopped&&!queue_completion_locked(op)){op->value["state"]="failed";op->value["errorCode"]="cleanupFailed";}
   }
  }
  close_store::reconcile(records,terminal,terminal_order,[](const operation&op){std::vector<HANDLE>handles;for(const auto&pin:op.pinned)handles.push_back(pin->handle);return (!op.completion||op.start_completion_queued)&&!handles.empty()&&game_process::wait_for_exit(handles,0)==game_process::exit_observation::stopped;});
 }

 public:
 close_service():worker([this]{for(;;){std::shared_ptr<operation>op;{std::unique_lock lock(mutex);wake.wait(lock,[&]{return stopping||!queue.empty();});if(stopping&&queue.empty())return;op=queue.front();queue.pop_front();worker_active=true;}run(op);{std::lock_guard lock(mutex);worker_active=false;}}}){}
 ~close_service(){{std::lock_guard lock(mutex);stopping=true;}wake.notify_one();worker.join();}
 // Callback must perform only bounded in-memory admission/lifecycle checks.
 // Never wait, perform file/network I/O or join a worker while this mutex is held.
 template<class Callback> bool with_idle_close_worker(Callback callback){
  std::lock_guard lock(mutex);if(stopping||worker_active||!queue.empty())return false;
  return callback(std::as_const(records));
 }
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
     {std::lock_guard lifecycle(proc::managed_session.mutex);if(proc::managed_session.relationship_generation!=op->generation||proc::managed_session.start_pending()||proc::managed_session.start_effects.blocks_force()||!proc::managed_session.snapshot().session.empty()||(!display_guard::active_token.empty()&&(display_guard::active_token!=op->lease||display_guard::active_owner!=op->display)))return {{"schemaVersion",2},{"errorCode","sessionChanged"}};}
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
    // Reconciliation may have completed a graceful close before a late Force
    // replay. Return that same receipt, as the terminal cache does; never queue
    // new effects or accept a changed original target/revision/owner tuple.
    if(op->request_signature!=signature){auto normalized=request;normalized["action"]="graceful";if((!op->force&&op->value["state"]!="stopped")||normalized.dump()!=op->request_signature)return {{"schemaVersion",2},{"errorCode","operationChanged"}};}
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
   // After a disconnect the guardian restores the display on its own once the grace period ends: no lease is
   // active, but the paused session still exists and keeps its display owner. The restoration receipt proves the
   // saved lease is gone, so the exact owner/session can still be closed.
   display_owner restored_owner;
   if(display_guard::active_token.empty()&&!op->session.empty()&&!op->owner.empty()&&!op->lease.empty()&&op->session==state.session&&op->owner==state.owner){
    const auto retained=proc::proc.session_display_owner();
    if(retained.session_matches(state.session,state.app,state.owner)&&display_guard::released(op->lease,retained))restored_owner=retained;
   }
   const bool restored_scope=!restored_owner.empty();
   if(!restored_scope&&(!close_order::same_scope(op->session,op->owner,op->lease,state.session,state.owner,display_guard::active_token)||!display_guard::token_valid(op->lease)||!display_guard::active_owner.session_matches(state.session,state.app,state.owner)))return {{"schemaVersion",2},{"errorCode","sessionChanged"}};
   for(const auto&identity:op->processes){auto checked=game_process::checked(identity,0);if(!checked)return {{"schemaVersion",2},{"errorCode","identityChanged"}};auto pin=std::make_shared<pinned_process>();pin->handle=checked;op->pinned.push_back(std::move(pin));}
   if(proc::managed_session.begin_owned_end(id,state.session,state.app,state.owner)!=end_result::started)return {{"schemaVersion",2},{"errorCode","busy"}};
   op->display=restored_scope?restored_owner:display_guard::active_owner;op->generation=proc::managed_session.relationship_generation;
   auto captured=nvhttp::capture_completed_start_release(op->display.client,op->display.session,op->display.app,op->display.stream,op->lease);
   if(!captured.known){proc::managed_session.finish_owned_end(id,state.session,state.owner);return {{"schemaVersion",2},{"errorCode","unknown"}};}
   op->completion=std::move(captured.binding); // immutable before records/queue publication
   if(restored_scope)op->restored.store(true);
  }
  op->value={{"schemaVersion",2},{"operationID",id},{"outcome","accepted"},{"state","accepted"},{"errorCode","none"},{"streamStopped",false},{"displayRestored",false}};
  json reply;{std::lock_guard lock(mutex);records[key]=op;queue.push_back(op);reply=op->value;}wake.notify_one();return reply;
 }
};
inline close_service& service(){static close_service value;return value;}
}
#endif
