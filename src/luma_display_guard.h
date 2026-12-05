#pragma once
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
#include <windows.h>
#include <bcrypt.h>
#include <winhttp.h>
#include <filesystem>
#include <fstream>
#include <vector>
#include <string>
#include <algorithm>
#include <cwctype>
#include <memory>
#include <atomic>
#include <map>
#include <deque>
#include <mutex>
#include <nlohmann/json.hpp>
#include "luma_display_guard_policy.h"
#include "luma_display_recovery.h"
#include "luma_start_failure.h"
#include "config.h"
#include "luma_stream_intent_v2.h"
#include "luma_display_modes.h"
#include "httpcommon.h"
#include "luma_display_owner.h"
#include "platform/windows/virtual_display.h"

namespace luma::display_guard {
namespace fs=std::filesystem;
using json=nlohmann::json;
struct handle {
 HANDLE value=nullptr;
 handle()=default;explicit handle(HANDLE h):value(h){}
 ~handle(){if(value&&value!=INVALID_HANDLE_VALUE)CloseHandle(value);}
 handle(const handle&)=delete;handle&operator=(const handle&)=delete;
 void reset(HANDLE h=nullptr){if(value&&value!=INVALID_HANDLE_VALUE)CloseHandle(value);value=h;}
};
inline fs::path root(){wchar_t name[32768]{};auto n=GetModuleFileNameW(nullptr,name,32768);if(!n||n>=32768)throw std::runtime_error("Module path unavailable");return fs::path(name).parent_path();}
inline fs::path file(){return root()/L"config"/L"display-lease.json";}
inline void log(const std::string &message){try{
 fs::create_directories(root()/L"config");handle out(CreateFileW((root()/L"config"/L"display-guardian.log").c_str(),FILE_APPEND_DATA,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr));
 if(out.value==INVALID_HANDLE_VALUE)return;auto line=std::to_string(GetTickCount64())+" "+message+"\n";DWORD written=0;WriteFile(out.value,line.data(),(DWORD)line.size(),&written,nullptr);
 }catch(...) {}}
inline unsigned long long creation(HANDLE process){FILETIME start,end,kernel,user;if(!GetProcessTimes(process,&start,&end,&kernel,&user))return 0;ULARGE_INTEGER i;i.LowPart=start.dwLowDateTime;i.HighPart=start.dwHighDateTime;return i.QuadPart;}
inline bool token_valid(const std::string&s){return s.size()==32&&std::all_of(s.begin(),s.end(),[](char c){return (c>='0'&&c<='9')||(c>='a'&&c<='f');});}
inline std::wstring event_name(const std::string&t,const wchar_t*suffix){return L"Local\\Luma-Test-Display-"+std::wstring(t.begin(),t.end())+suffix;}
// Transfer and restore serialize on the old lease. No check/apply gap may
// restore physical topology after a successor has claimed the virtual display.
struct lease_gate {
 handle mutex;bool locked=false;
 explicit lease_gate(const std::string&t){mutex.reset(CreateMutexW(nullptr,FALSE,event_name(t,L"-operation").c_str()));if(mutex.value){auto reason=WaitForSingleObject(mutex.value,1000);locked=reason==WAIT_OBJECT_0||reason==WAIT_ABANDONED;}}
 ~lease_gate(){if(locked)ReleaseMutex(mutex.value);}
};
inline std::string new_token(){GUID g;if(BCryptGenRandom(nullptr,(PUCHAR)&g,sizeof(g),BCRYPT_USE_SYSTEM_PREFERRED_RNG)!=0)throw std::runtime_error("Lease identity unavailable");const char* hex="0123456789abcdef";std::string s;for(auto c:std::vector<unsigned char>((unsigned char*)&g,(unsigned char*)&g+sizeof(g))){s+=hex[c>>4];s+=hex[c&15];}return s;}
template<class T> inline std::vector<unsigned char> bytes(const std::vector<T>&v){auto p=reinterpret_cast<const unsigned char*>(v.data());return v.empty()?std::vector<unsigned char>{}:std::vector<unsigned char>(p,p+v.size()*sizeof(T));}
template<class T> inline std::vector<T> unpack(const json&j){auto v=j.get<std::vector<unsigned char>>();if(v.size()%sizeof(T)||v.size()/sizeof(T)>128)throw std::runtime_error("Invalid display snapshot");std::vector<T> result(v.size()/sizeof(T));if(!v.empty())memcpy(result.data(),v.data(),v.size());return result;}
struct topology{std::vector<DISPLAYCONFIG_PATH_INFO> paths;std::vector<DISPLAYCONFIG_MODE_INFO> modes;};
inline topology query(){for(int n=0;n<5;n++){UINT32 paths=0,modes=0;auto code=GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS,&paths,&modes);if(code)throw std::runtime_error("Display query unavailable");if(paths>128||modes>128)throw std::runtime_error("Too many displays");topology t;t.paths.resize(paths);t.modes.resize(modes);code=QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS,&paths,t.paths.data(),&modes,t.modes.data(),nullptr);if(code==ERROR_INSUFFICIENT_BUFFER||code==ERROR_GEN_FAILURE||code==ERROR_NOT_READY){Sleep(25*(n+1));continue;}if(code)throw std::runtime_error("Display query failed");t.paths.resize(paths);t.modes.resize(modes);return t;}throw std::runtime_error("Display query changed repeatedly");}
inline std::wstring source_name(const DISPLAYCONFIG_PATH_INFO&p){DISPLAYCONFIG_SOURCE_DEVICE_NAME n{};n.header.type=DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME;n.header.size=sizeof(n);n.header.adapterId=p.sourceInfo.adapterId;n.header.id=p.sourceInfo.id;if(DisplayConfigGetDeviceInfo(&n.header))throw std::runtime_error("Display identity unavailable");return n.viewGdiDeviceName;}
inline bool virtual_source_once(const DISPLAYCONFIG_PATH_INFO&p){auto name=source_name(p);DISPLAY_DEVICEW d{};d.cb=sizeof(d);for(DWORD i=0;EnumDisplayDevicesW(nullptr,i,&d,0);i++){if(name==d.DeviceName){std::wstring label=d.DeviceString;return label.find(L"Virtual")!=std::wstring::npos||label.find(L"SudoMaker")!=std::wstring::npos||(d.StateFlags&DISPLAY_DEVICE_MIRRORING_DRIVER);}d={};d.cb=sizeof(d);}throw std::runtime_error("Display adapter unavailable");}
inline bool virtual_source(const DISPLAYCONFIG_PATH_INFO&p){
 for(int attempt=0;;attempt++){
  try{return virtual_source_once(p);}
  catch(const std::runtime_error&){if(attempt==2)throw;log("transient display enumeration retry "+std::to_string(attempt+1));Sleep(50*(attempt+1));}
 }
}
inline bool same_target(const DISPLAYCONFIG_PATH_INFO&a,const DISPLAYCONFIG_PATH_INFO&b){return a.targetInfo.adapterId.LowPart==b.targetInfo.adapterId.LowPart&&a.targetInfo.adapterId.HighPart==b.targetInfo.adapterId.HighPart&&a.targetInfo.id==b.targetInfo.id;}
inline bool owned(const DISPLAYCONFIG_PATH_INFO&p,const json&lease){return lease.value("bound",false)&&p.targetInfo.adapterId.LowPart==lease.at("ownedLow").get<DWORD>()&&p.targetInfo.adapterId.HighPart==lease.at("ownedHigh").get<LONG>()&&p.targetInfo.id==lease.at("ownedTarget").get<UINT32>();}
inline bool matches(const topology&a,const topology&b){if(a.paths.size()!=b.paths.size())return false;for(const auto&p:a.paths){auto found=std::find_if(b.paths.begin(),b.paths.end(),[&](const auto&q){return same_target(p,q);});if(found==b.paths.end())return false;auto x=p.sourceInfo.modeInfoIdx,y=found->sourceInfo.modeInfoIdx;if(x>=a.modes.size()||y>=b.modes.size())return false;const auto&u=a.modes[x].sourceMode;const auto&v=b.modes[y].sourceMode;if(u.width!=v.width||u.height!=v.height||u.position.x!=v.position.x||u.position.y!=v.position.y)return false;const auto&r=p.targetInfo.refreshRate;const auto&s=found->targetInfo.refreshRate;if((unsigned long long)r.Numerator*s.Denominator!=(unsigned long long)s.Numerator*r.Denominator)return false;}return true;}
inline json read(){std::ifstream input(file(),std::ios::binary);if(!input)throw std::runtime_error("No display lease");auto size=fs::file_size(file());if(size>262144)throw std::runtime_error("Oversized display lease");json j;input>>j;if(j.at("version")!=1||!token_valid(j.at("token").get<std::string>())||j.at("pid").get<DWORD>()==0)throw std::runtime_error("Invalid display lease");(void)unpack<DISPLAYCONFIG_PATH_INFO>(j.at("paths"));(void)unpack<DISPLAYCONFIG_MODE_INFO>(j.at("modes"));return j;}
inline void write(const json&j){fs::create_directories(file().parent_path());auto temporary=file();temporary+=L".tmp";{std::ofstream output(temporary,std::ios::binary|std::ios::trunc);output<<j.dump();output.flush();if(!output)throw std::runtime_error("Display lease could not be saved");}if(!MoveFileExW(temporary.c_str(),file().c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH))throw std::runtime_error("Display lease could not be committed");}
inline bool current(const std::string&t){try{return read().at("token")==t;}catch(...){return false;}}
inline bool owner_identity(HANDLE owner,const json&j){if(creation(owner)!=j.at("start").get<unsigned long long>())return false;wchar_t name[32768]{};DWORD length=32768;if(!QueryFullProcessImageNameW(owner,0,name,&length))return false;auto expected=(root()/L"sunshine.exe").wstring();return CompareStringOrdinal(name,(int)length,expected.c_str(),(int)expected.size(),TRUE)==CSTR_EQUAL;}
// The standalone guardian runs before config initialization; persist the actual
// owner port in its lease. Foreign endpoints are explicit private configuration,
// never a hard-coded Apollo port and never this Host itself.
inline std::vector<unsigned short> other_host_ports(){
 unsigned short own=config::sunshine.port;
 if(fs::exists(file()))own=read().value("ownerPort",own);
 std::ifstream input(root()/L"config"/L"display-guard-hosts.json");
 if(!input)return {};
 json settings;input>>settings;auto ports=settings.at("otherHostPorts").get<std::vector<unsigned int>>();
 if(ports.size()>16)throw std::runtime_error("Too many configured Host ports");
 std::vector<unsigned short> result;
 for(auto port:ports){
  if(!port||port>65535)throw std::runtime_error("Invalid configured Host port");
  if(port==own){log("skip own Host port "+std::to_string(port));continue;}
  if(std::find(result.begin(),result.end(),port)==result.end())result.push_back((unsigned short)port);
 }
 return result;
}
inline bool probe_host_busy(unsigned short port){auto session=WinHttpOpen(L"Luma display recovery",WINHTTP_ACCESS_TYPE_NO_PROXY,nullptr,nullptr,0);if(!session)return true;WinHttpSetTimeouts(session,500,500,500,500);auto connection=WinHttpConnect(session,L"127.0.0.1",port,0);auto request=connection?WinHttpOpenRequest(connection,L"GET",L"/serverinfo",nullptr,WINHTTP_NO_REFERER,WINHTTP_DEFAULT_ACCEPT_TYPES,0):nullptr;std::string body;bool responded=request&&WinHttpSendRequest(request,WINHTTP_NO_ADDITIONAL_HEADERS,0,WINHTTP_NO_REQUEST_DATA,0,0,0)&&WinHttpReceiveResponse(request,nullptr);if(responded){char buffer[4096];DWORD count=0;while(body.size()<8192&&WinHttpReadData(request,buffer,sizeof(buffer),&count)&&count)body.append(buffer,count);}if(request)WinHttpCloseHandle(request);if(connection)WinHttpCloseHandle(connection);WinHttpCloseHandle(session);return responded&&body.find("SUNSHINE_SERVER_FREE")==std::string::npos;}
inline bool other_host_busy(){
 for(auto port:other_host_ports()){
  log("probe other Host port "+std::to_string(port));
  if(probe_host_busy(port))return true;
 }
 return false;
}
inline void remove_owned(const json&j){if(!j.value("bound",false))return;auto raw=j.at("guid").get<std::vector<unsigned char>>();if(raw.size()!=sizeof(GUID))return;GUID guid;memcpy(&guid,raw.data(),sizeof(guid));handle driver(SUDOVDA::OpenDevice(&SUDOVDA::SUVDA_INTERFACE_GUID));if(driver.value!=INVALID_HANDLE_VALUE&&SUDOVDA::CheckProtocolCompatible(driver.value))(void)SUDOVDA::RemoveVirtualDisplay(driver.value,guid);}
struct heartbeat_page {
 handle mapping;volatile LONG64* value=nullptr;luma::display_owner owner;
 ~heartbeat_page(){if(value)UnmapViewOfFile((void*)value);}
};
inline std::shared_ptr<heartbeat_page> heartbeat_state;
inline std::shared_ptr<heartbeat_page> open_heartbeat(const std::string&t,bool create){
 auto page=std::make_shared<heartbeat_page>();auto name=event_name(t,L"-heartbeat");
 page->mapping.reset(create?CreateFileMappingW(INVALID_HANDLE_VALUE,nullptr,PAGE_READWRITE,0,sizeof(LONG64),name.c_str()):OpenFileMappingW(FILE_MAP_READ|FILE_MAP_WRITE,FALSE,name.c_str()));
 if(!page->mapping.value)return {};
 page->value=(volatile LONG64*)MapViewOfFile(page->mapping.value,FILE_MAP_READ|FILE_MAP_WRITE,0,0,sizeof(LONG64));
 return page->value?page:std::shared_ptr<heartbeat_page>{};
}
inline bool heartbeat_fresh(const std::shared_ptr<heartbeat_page>&page){
 if(!page)return false;auto last=(unsigned long long)InterlockedCompareExchange64(page->value,0,0);
 auto now=GetTickCount64();return last&&now>=last&&now-last<10000;
}
// Updated by actual video progress, not an unrelated watchdog thread. Keeping
// the process alive while capture/sending stalls must not mask a sick Host.
inline void heartbeat(const luma::display_owner&owner){auto page=std::atomic_load(&heartbeat_state);if(page&&page->owner==owner)InterlockedExchange64(page->value,(LONG64)GetTickCount64());}
inline bool stream_active(const std::string&t){handle event(OpenEventW(SYNCHRONIZE,FALSE,event_name(t,L"-streaming").c_str()));return event.value&&WaitForSingleObject(event.value,0)==WAIT_OBJECT_0&&heartbeat_fresh(open_heartbeat(t,false));}

inline fs::path recovery_file(){return root()/L"config"/L"display-recovery.json";}
inline void recovery_status(const std::string&t,const char*state,int attempt){try{
 if(!current(t))return;
 auto temporary=recovery_file();temporary+=L".tmp";
 {std::ofstream out(temporary);out<<json{{"token",t},{"state",state},{"attempt",attempt},{"tick",GetTickCount64()}}.dump();out.flush();if(!out)return;}
 if(current(t))MoveFileExW(temporary.c_str(),recovery_file().c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH);
 }catch(...) {}}
inline bool recovery_failed(){try{std::ifstream input(recovery_file());json state;input>>state;return state.at("state")=="pending"&&current(state.at("token").get<std::string>());}catch(...){return false;}}
// Start/retry recovery independently. Do not reset a release event, rewrite a
// lease, or revive its heartbeat just because a user presses Try again.
inline void retry_recovery(){try{
 auto j=read();auto t=j.at("token").get<std::string>();
 handle existing(OpenMutexW(SYNCHRONIZE|MUTEX_MODIFY_STATE,FALSE,event_name(t,L"-watcher").c_str()));
 if(existing.value){auto reason=WaitForSingleObject(existing.value,0);if(reason==WAIT_TIMEOUT)return;if(reason==WAIT_OBJECT_0||reason==WAIT_ABANDONED)ReleaseMutex(existing.value);}
 auto path=root()/L"LumaDisplayGuard.exe";
 std::wstring command=L"\""+path.wstring()+L"\" --luma-display-recover-stale";
 STARTUPINFOW startup{};startup.cb=sizeof(startup);PROCESS_INFORMATION info{};
 if(CreateProcessW(path.c_str(),command.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,root().c_str(),&startup,&info)){CloseHandle(info.hThread);CloseHandle(info.hProcess);log("independent recovery retry requested "+t);}
 }catch(const std::exception&e){log(std::string("recovery retry unavailable: ")+e.what());}}
// Windows exposes no documented per-source DPI setter. These private packets
// are guarded by ABI sizes, a successful read, supported range and readback.
// The live read-only probe on ownPC verified their layout (2026-10-22).
// No global SPI/registry fallback is permitted. Only the exact leased SudoVDA
// source is eligible, and a shared/cloned physical source is always refused.
struct dpi_get_packet {DISPLAYCONFIG_DEVICE_INFO_HEADER header;int minimum,current,maximum;};
struct dpi_set_packet {DISPLAYCONFIG_DEVICE_INFO_HEADER header;int relative;};
static_assert(sizeof(DISPLAYCONFIG_DEVICE_INFO_HEADER)==20&&sizeof(dpi_get_packet)==32&&sizeof(dpi_set_packet)==24,"DPI packet ABI changed");
inline constexpr int dpi_scales[]={100,125,150,175,200,225,250,300,350,400,450,500};
inline int dpi_percent(const dpi_get_packet&value){int index=-value.minimum+value.current;return value.minimum<=0&&value.maximum>=0&&index>=0&&index<(int)std::size(dpi_scales)?dpi_scales[index]:0;}
inline bool dpi_source_safe(const DISPLAYCONFIG_PATH_INFO&path,const topology&active,const json&lease){
 if(!owned(path,lease)||!virtual_source(path))return false;
 DISPLAYCONFIG_TARGET_DEVICE_NAME target{};target.header={DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME,sizeof(target),path.targetInfo.adapterId,path.targetInfo.id};
 if(DisplayConfigGetDeviceInfo(&target.header))return false;
 std::wstring hardware=target.monitorDevicePath;std::transform(hardware.begin(),hardware.end(),hardware.begin(),::towupper);
 if(hardware.rfind(L"\\\\?\\DISPLAY#SMKD1CE#",0)!=0)return false;
 for(const auto&other:active.paths)if(!same_target(path,other)&&other.sourceInfo.adapterId.LowPart==path.sourceInfo.adapterId.LowPart&&other.sourceInfo.adapterId.HighPart==path.sourceInfo.adapterId.HighPart&&other.sourceInfo.id==path.sourceInfo.id)return false;
 return true;
}
inline bool dpi_read(const DISPLAYCONFIG_PATH_INFO&path,dpi_get_packet&value){
 value={};value.header={(DISPLAYCONFIG_DEVICE_INFO_TYPE)-3,sizeof(value),path.sourceInfo.adapterId,path.sourceInfo.id};
 return DisplayConfigGetDeviceInfo(&value.header)==ERROR_SUCCESS&&dpi_percent(value)!=0;
}
inline bool dpi_write_percent(const DISPLAYCONFIG_PATH_INFO&path,int percent){
 dpi_get_packet before{};if(!dpi_read(path,before))return false;
 auto at=std::find(std::begin(dpi_scales),std::end(dpi_scales),percent);if(at==std::end(dpi_scales))return false;
 int relative=(int)(at-std::begin(dpi_scales))+before.minimum;
 if(relative<before.minimum||relative>before.maximum)return false;
 dpi_set_packet value{};value.header={(DISPLAYCONFIG_DEVICE_INFO_TYPE)-4,sizeof(value),path.sourceInfo.adapterId,path.sourceInfo.id};value.relative=relative;
 if(DisplayConfigSetDeviceInfo(&value.header)!=ERROR_SUCCESS)return false;
 for(int attempt=0;attempt<20;attempt++){dpi_get_packet after{};if(dpi_read(path,after)&&dpi_percent(after)==percent)return true;Sleep(25);}
 return false;
}
// Active-path absence is not proof of resource deletion: a target can merely
// be disabled. Only a successful all-path enumeration can retire its DPI debt.
inline display_recovery::target_presence owned_target_presence(const json&lease){
 if(!lease.value("bound",false))return display_recovery::target_presence::unknown;
 for(int attempt=0;attempt<5;attempt++){
  UINT32 paths=0,modes=0;
  if(GetDisplayConfigBufferSizes(QDC_ALL_PATHS,&paths,&modes)||paths>128||modes>128)return display_recovery::target_presence::unknown;
  topology all;all.paths.resize(paths);all.modes.resize(modes);
  auto code=QueryDisplayConfig(QDC_ALL_PATHS,&paths,all.paths.data(),&modes,all.modes.data(),nullptr);
  if(code==ERROR_INSUFFICIENT_BUFFER||code==ERROR_GEN_FAILURE||code==ERROR_NOT_READY){Sleep(25*(attempt+1));continue;}
  if(code)return display_recovery::target_presence::unknown;
  all.paths.resize(paths);
  return std::any_of(all.paths.begin(),all.paths.end(),[&](const auto&p){return owned(p,lease);})?display_recovery::target_presence::present:display_recovery::target_presence::absent;
 }
 return display_recovery::target_presence::unknown;
}
inline void remember_user_dpi(json&lease,const topology&active);
inline display_recovery::dpi_result restore_session_dpi(json&lease,const topology&active){
 using namespace display_recovery;
 if(!lease.contains("dpi")||!lease["dpi"].value("dirty",false))return dpi_result::not_required;
 remember_user_dpi(lease,active);
 const auto previous=lease["dpi"].at("previousPercent").get<int>();
 if(std::find(std::begin(dpi_scales),std::end(dpi_scales),previous)==std::end(dpi_scales))return dpi_result::pending;
 auto path=std::find_if(active.paths.begin(),active.paths.end(),[&](const auto&p){return owned(p,lease);});
 const bool found=path!=active.paths.end();
 auto action=classify_target(found,found&&dpi_source_safe(*path,active,lease),found?target_presence::unknown:owned_target_presence(lease));
 if(action==dpi_action::retire_absent){
  lease["dpi"]["dirty"]=false;lease["dpi"]["result"]="retired_owned_target_absent";write(lease);
  log("owned DPI obligation retired: exact target absent from all paths");return dpi_result::retired_target_absent;
 }
 if(action!=dpi_action::restore_active){log("DPI restoration pending: exact owned virtual source unavailable or unsafe");return dpi_result::pending;}
 dpi_get_packet current{};
 if(!dpi_read(*path,current)||(dpi_percent(current)!=previous&&!dpi_write_percent(*path,previous))){log("DPI restoration pending: per-source write/readback failed");return dpi_result::pending;}
 lease["dpi"]["dirty"]=false;lease["dpi"]["result"]="restored";write(lease);log("owned virtual DPI restored "+std::to_string(previous));return dpi_result::restored;
}
// Production Win32 effects for the portable recovery algorithm. The caller
// holds the existing exact lease gate and has applied the owner/stream fences.
struct recovery_effects {
 const std::string&token;json&lease;const topology&active;topology&baseline;
 bool current(){return display_guard::current(token);}
 display_recovery::dpi_result restore_dpi(){
  try{return restore_session_dpi(lease,active);}
  catch(const std::exception&e){log(std::string("DPI restoration pending: ")+e.what());return display_recovery::dpi_result::pending;}
 }
 bool restore_physical(){
  // Validate/apply only the exact stored arrangement. No unscoped fallback.
  if(baseline.paths.empty())return true;
  auto flags=SDC_USE_SUPPLIED_DISPLAY_CONFIG|SDC_ALLOW_CHANGES;
  auto code=SetDisplayConfig((UINT32)baseline.paths.size(),baseline.paths.data(),(UINT32)baseline.modes.size(),baseline.modes.data(),flags|SDC_VALIDATE);
  if(!code)code=SetDisplayConfig((UINT32)baseline.paths.size(),baseline.paths.data(),(UINT32)baseline.modes.size(),baseline.modes.data(),flags|SDC_APPLY|SDC_SAVE_TO_DATABASE);
  if(code)log("restore retry code "+std::to_string(code));
  return code==ERROR_SUCCESS;
 }
 bool physical_matches(){return matches(baseline,query());}
 void remove_owned(){display_guard::remove_owned(lease);}
};

inline bool restore(const std::string&t,bool normal){
 for(int attempt=0;attempt<40;attempt++){
  recovery_status(t,"retrying",attempt+1);
  if(!current(t)){log("skip replaced lease "+t);return true;}
  try{
   lease_gate gate(t);if(!gate.locked)throw std::runtime_error("Display lease operation busy");
   if(!current(t))return true;
   auto j=read();handle owner(OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,j.at("pid").get<DWORD>()));bool alive=owner.value&&owner_identity(owner.value,j)&&WaitForSingleObject(owner.value,0)==WAIT_TIMEOUT;
   topology baseline{unpack<DISPLAYCONFIG_PATH_INFO>(j.at("paths")),unpack<DISPLAYCONFIG_MODE_INFO>(j.at("modes"))};auto active=query();bool own=false,foreign=false;
   for(const auto&p:active.paths){if(owned(p,j)){own=true;continue;}bool known=std::any_of(baseline.paths.begin(),baseline.paths.end(),[&](const auto&q){return same_target(p,q);});if(!known||virtual_source(p))foreign=true;}
   auto decision=guard_policy::decide({true,alive,normal,foreign,other_host_busy()||(alive&&stream_active(t)),own,matches(baseline,active)});
   recovery_effects effects{t,j,active,baseline};
   auto result=display_recovery::attempt(decision,effects);
   if(result.physical_verified&&result.dpi==display_recovery::dpi_result::pending)log("physical topology verified; owned DPI restoration remains pending "+t);
   if(result.complete){recovery_status(t,"restored",attempt+1);if(current(t))fs::remove(file());log("restored "+t);return true;}
  }catch(const std::exception&e){log(std::string("recovery retry: ")+e.what());}
  Sleep(attempt==0?500:attempt==1?1000:attempt==2?2000:5000);
 }
 recovery_status(t,"pending",40);
 log("recovery pending; ownership/device state prevented safe restoration "+t);return false;
}
inline int guardian(const std::string&t,bool stale=false){
 if(!token_valid(t))return 2;
 handle mutex(CreateMutexW(nullptr,TRUE,event_name(t,L"-watcher").c_str()));auto mutex_error=GetLastError();if(!mutex.value)return 3;
 if(mutex_error==ERROR_ALREADY_EXISTS){if(!stale)return 3;auto waited=WaitForSingleObject(mutex.value,16000);if(waited!=WAIT_OBJECT_0&&waited!=WAIT_ABANDONED)return 3;if(!current(t))return 0;}
 try{
  auto j=read();if(j.at("token")!=t)return 0;
  handle owner(OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,j.at("pid").get<DWORD>()));
  bool alive=owner.value&&owner_identity(owner.value,j)&&WaitForSingleObject(owner.value,0)==WAIT_TIMEOUT;
  if(stale&&alive&&stream_active(t))return 0;
  if(!stale){
   if(!alive)return restore(t,false)?0:4;
   handle ready(OpenEventW(EVENT_MODIFY_STATE,FALSE,event_name(t,L"-ready").c_str()));
   handle release(OpenEventW(SYNCHRONIZE,FALSE,event_name(t,L"-release").c_str()));
   if(!ready.value||!release.value)return 2;
   handle streaming(OpenEventW(SYNCHRONIZE,FALSE,event_name(t,L"-streaming").c_str()));
   handle disconnected(OpenEventW(SYNCHRONIZE,FALSE,event_name(t,L"-disconnected").c_str()));
   if(!streaming.value||!disconnected.value)return 2;
   guard_policy::grace_deadline grace(GetTickCount64());
   SetEvent(ready.value);log("armed "+t);
   auto pulse=open_heartbeat(t,false);if(!pulse)return 2;
   bool active=false,missing=false;
   for(;;){
    // Poll independently of the owner handles: a suspended/deadlocked Host
    // does not signal its process handle or clear its streaming event.
    HANDLE waits[]={owner.value,release.value};
    auto timeout=active?1000UL:std::min(1000UL,grace.remaining(GetTickCount64()));
    auto reason=WaitForMultipleObjects(2,waits,FALSE,timeout);
    if(reason==WAIT_OBJECT_0||reason==WAIT_OBJECT_0+1){
     log(std::string(reason==WAIT_OBJECT_0?"engine exited ":"release requested ")+t);
     return restore(t,reason==WAIT_OBJECT_0+1)?0:4;
    }
    if(reason!=WAIT_TIMEOUT)return 2;
    bool signaled=WaitForSingleObject(streaming.value,0)==WAIT_OBJECT_0;
    bool fresh=heartbeat_fresh(pulse);
    if(signaled&&fresh){
     if(!active)log(missing?"heartbeat resumed "+t:"stream connected "+t);
     active=true;missing=false;grace.connected();continue;
    }
    if(active){
     active=false;missing=signaled&&!fresh;grace.disconnected(GetTickCount64());
     log(missing?"heartbeat missing; independent 60s recovery armed "+t:"stream disconnected; independent 60s recovery armed "+t);
    }
    if(grace.expired(GetTickCount64())){
     log(missing?"heartbeat grace expired "+t:"inactive stream grace expired "+t);
     bool restored=restore(t,true);
     if(!restored&&current(t)&&stream_active(t)){active=true;missing=false;grace.connected();continue;}
     return restored?0:4;
    }
   }
  }
  bool authorized=false;
  if(alive){
   handle release(OpenEventW(SYNCHRONIZE,FALSE,event_name(t,L"-release").c_str()));
   authorized=recovery_failed()||(release.value&&WaitForSingleObject(release.value,0)==WAIT_OBJECT_0);
   if(!authorized)return 0;
  }
  return restore(t,authorized)?0:4;
 }catch(const std::exception&e){log(std::string("guardian failed: ")+e.what());return 2;}
}
inline handle child,ready_event,release_event,streaming_event,disconnected_event;
inline std::string active_token;
inline luma::display_owner active_owner;
inline bool matches_owner(const luma::display_owner&owner){return active_owner==owner;}
inline void save_owner(json&j,const luma::display_owner&owner){j["sessionID"]=owner.session;j["appUUID"]=owner.app;j["clientID"]=owner.client;j["streamID"]=owner.stream;}
inline std::string lease_id_for(const std::string&session,const std::string&app,const std::string&client){return !active_token.empty()&&current(active_token)&&active_owner.session_matches(session,app,client)?active_token:std::string{};}

inline bool launch(){
 auto page=open_heartbeat(active_token,true);if(!page)return false;
 page->owner=active_owner;std::atomic_store(&heartbeat_state,page);heartbeat(active_owner);
 ready_event.reset(CreateEventW(nullptr,TRUE,FALSE,event_name(active_token,L"-ready").c_str()));release_event.reset(CreateEventW(nullptr,TRUE,FALSE,event_name(active_token,L"-release").c_str()));
 streaming_event.reset(CreateEventW(nullptr,TRUE,FALSE,event_name(active_token,L"-streaming").c_str()));
 disconnected_event.reset(CreateEventW(nullptr,FALSE,FALSE,event_name(active_token,L"-disconnected").c_str()));
 if(!ready_event.value||!release_event.value||!streaming_event.value||!disconnected_event.value)return false;
 std::wstring command=L"\""+(root()/L"LumaDisplayGuard.exe").wstring()+L"\" --luma-display-guard "+std::wstring(active_token.begin(),active_token.end());
 STARTUPINFOW startup{};startup.cb=sizeof(startup);PROCESS_INFORMATION info{};
 DWORD flags=CREATE_NO_WINDOW;BOOL in_job=FALSE;IsProcessInJob(GetCurrentProcess(),nullptr,&in_job);
 if(in_job){JOBOBJECT_EXTENDED_LIMIT_INFORMATION job{};if(!QueryInformationJobObject(nullptr,JobObjectExtendedLimitInformation,&job,sizeof(job),nullptr))return false;if(job.BasicLimitInformation.LimitFlags&JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)flags|=CREATE_BREAKAWAY_FROM_JOB;}
 if(!CreateProcessW((root()/L"LumaDisplayGuard.exe").c_str(),command.data(),nullptr,nullptr,FALSE,flags,nullptr,root().c_str(),&startup,&info))return false;
 CloseHandle(info.hThread);child.reset(info.hProcess);HANDLE waits[]={ready_event.value,child.value};return WaitForMultipleObjects(2,waits,FALSE,2000)==WAIT_OBJECT_0;
}
inline bool owns_current_lease(){return !active_token.empty()&&current(active_token);}
inline fs::path dpi_preferences_file(){return root()/L"config"/L"dpi-preferences-v2.json";}
inline json dpi_preferences(){auto path=dpi_preferences_file();if(!fs::exists(path))return json::object();if(fs::file_size(path)>65536)throw std::runtime_error("DPI preference file too large");std::ifstream f(path);auto value=json::parse(f);if(!value.is_object())throw std::runtime_error("DPI preference format invalid");return value;}
inline void remember_user_dpi(json&lease,const topology&active){
 if(!lease.contains("dpi")||!lease["dpi"].contains("preferenceKey")||!stream_intent::capture_user_dpi(lease["dpi"].value("applied",false),lease["dpi"].value("userObservationAllowed",false),lease["dpi"].value("preferenceCaptured",false)))return;
 auto path=std::find_if(active.paths.begin(),active.paths.end(),[&](const auto&p){return owned(p,lease);});
 if(path==active.paths.end()||!dpi_source_safe(*path,active,lease))return;
 dpi_get_packet value{};if(!dpi_read(*path,value))return;
 const int current_percent=dpi_percent(value);
 if(current_percent==lease["dpi"].value("requestedPercent",0)){lease["dpi"]["preferenceCaptured"]=true;write(lease);return;}
 auto preferences=dpi_preferences();const auto key=lease["dpi"]["preferenceKey"].get<std::string>();
 if(preferences.size()>=256&&!preferences.contains(key))return;
 preferences[key]=current_percent;
 auto file=dpi_preferences_file(),temporary=file;temporary+=L".tmp";
 {std::ofstream output(temporary,std::ios::trunc);output<<preferences.dump();output.flush();if(!output)return;}
 if(!MoveFileExW(temporary.c_str(),file.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH))throw std::runtime_error("DPI preference could not be saved");
 lease["dpi"]["preferenceCaptured"]=true;write(lease);
}
inline bool apply_session_dpi(int width,int height=0,const std::string&options={}){try{
 if(!owns_current_lease())return start_failure::reject("displayScaleUnavailable");
 lease_gate operation(active_token);if(!operation.locked||!owns_current_lease())return start_failure::reject("displayRestorePending");
 auto lease=read();auto active=query();auto path=std::find_if(active.paths.begin(),active.paths.end(),[&](const auto&p){return owned(p,lease);});
 if(path==active.paths.end()||!dpi_source_safe(*path,active,lease))return start_failure::reject("displayScaleUnavailable");
 dpi_get_packet before{};if(!dpi_read(*path,before))return start_failure::reject("displayScaleUnavailable");
 int percent=width==1512?100:width==2268?150:width==3024?200:width==2560&&height==1664?175:0;
 std::string key;auto intent=options.empty()?json::object():json::parse(options);
 if(intent.contains("displayContext")){
  const auto&context=intent.at("displayContext");
  if(context.at("pixelWidth")!=width||context.at("pixelHeight")!=height)return start_failure::reject("displayScaleUnavailable");
  percent=stream_intent::nearest_dpi(width,context.at("visibleWidthMilliPoints").get<std::uint64_t>(),0,11);
  auto stamp=display_modes::driver_stamp();if(stamp.empty())return start_failure::reject("displayScaleUnavailable");
  wchar_t computer[256]{};DWORD length=256;if(!GetComputerNameW(computer,&length))return start_failure::reject("displayScaleUnavailable");
  // Host machine+driver+authenticated paired client+screen+pixel dimensions.
  key=json::array({http::unique_id,stamp,active_owner.client,context.at("macScreenID"),width,height}).dump();
  auto preferences=dpi_preferences();if(preferences.contains(key)&&preferences[key].is_number_integer())percent=preferences[key].get<int>();
 }
 if(!percent)return true;
 // Index range comes from this exact driver's per-source readback.
 const int desired=percent;int selected=0,distance=10000;
 for(int i=0;i<(int)std::size(dpi_scales);i++){const int relative=i+before.minimum;if(relative<before.minimum||relative>before.maximum)continue;const int d=std::abs(dpi_scales[i]-desired);if(d<distance){selected=dpi_scales[i];distance=d;}}
 if(!selected)return start_failure::reject("displayScaleUnavailable");percent=selected;
 if(!lease.contains("dpi")||!lease["dpi"].value("dirty",false))lease["dpi"]={{"previousPercent",dpi_percent(before)},{"dirty",true}};
 lease["dpi"]["requestedPercent"]=percent;lease["dpi"]["applied"]=false;lease["dpi"]["userObservationAllowed"]=false;lease["dpi"]["preferenceCaptured"]=false;if(!key.empty())lease["dpi"]["preferenceKey"]=key;write(lease);
 if(dpi_percent(before)!=percent&&!dpi_write_percent(*path,percent))return start_failure::reject("displayScaleUnavailable");
 lease["dpi"]["applied"]=true;write(lease);log("owned virtual DPI verified "+std::to_string(percent));return true;
 }catch(const std::exception&e){log(std::string("owned virtual DPI unavailable: ")+e.what());return start_failure::reject("displayScaleUnavailable");}}

inline bool set_streaming(bool active,const luma::display_owner&owner){
 if(!owns_current_lease()||!matches_owner(owner)){log("ignored stale stream transition session="+owner.session+" stream="+owner.stream);return false;}
 if(active&&release_event.value&&WaitForSingleObject(release_event.value,0)==WAIT_OBJECT_0)return false;
 if(active){try{lease_gate gate(active_token);if(!gate.locked||!owns_current_lease()||!matches_owner(owner))return false;auto lease=read();if(lease.contains("dpi")){lease["dpi"]["userObservationAllowed"]=true;write(lease);}}catch(const std::exception&e){log(std::string("DPI stream observation unavailable: ")+e.what());return false;}heartbeat(owner);if(streaming_event.value)SetEvent(streaming_event.value);log("stream started session="+owner.session+" stream="+owner.stream+" lease="+active_token);}
 else {if(streaming_event.value)ResetEvent(streaming_event.value);if(disconnected_event.value)SetEvent(disconnected_event.value);log("stream stopped session="+owner.session+" stream="+owner.stream+" lease="+active_token);}
 return true;
}
inline bool begin(const luma::display_owner&owner={}){try{
 if(!active_token.empty()&&current(active_token)){
  if(release_event.value&&WaitForSingleObject(release_event.value,0)==WAIT_OBJECT_0){bool failed=recovery_failed();retry_recovery();return start_failure::reject(failed?"displayRestoreFailed":"displayRestorePending");}
  if(child.value&&WaitForSingleObject(child.value,0)==WAIT_TIMEOUT){
   if(matches_owner(owner))return true;
   auto old=active_token;lease_gate gate(old);if(!gate.locked||!current(old))return start_failure::reject("displayRestorePending");
   auto j=read();active_token=new_token();active_owner=owner;j["token"]=active_token;save_owner(j,owner);write(j);
   log("lease transferred session="+owner.session+" stream="+owner.stream+" lease="+active_token);
   if(launch())return true;
   if(release_event.value)SetEvent(release_event.value);retry_recovery();return start_failure::reject("guardianUnavailable");
  }
  retry_recovery();return start_failure::reject(recovery_failed()?"displayRestoreFailed":"displayRestorePending");
 }
 if(fs::exists(file())){bool failed=recovery_failed();retry_recovery();log("previous recovery must finish before a new display lease");return start_failure::reject(failed?"displayRestoreFailed":"displayRestorePending");}
 auto baseline=query();for(const auto&p:baseline.paths)if(virtual_source(p)){log("refused baseline containing a foreign virtual display");return start_failure::reject("displayLeaseBusy");}
 if(other_host_busy()){log("another host is busy; display lease refused");return start_failure::reject("anotherHostBusy");}
 active_token=new_token();active_owner=owner;auto start=creation(GetCurrentProcess());if(!start)return start_failure::reject("guardianUnavailable");
 json j={{"version",1},{"token",active_token},{"pid",GetCurrentProcessId()},{"start",start},{"ownerPort",config::sunshine.port},{"bound",false},{"paths",bytes(baseline.paths)},{"modes",bytes(baseline.modes)}};
 save_owner(j,owner);write(j);if(launch())return true;
 // No display changes have happened yet. Failure to arm is fail-closed.
 if(current(active_token))fs::remove(file());log("guardian did not arm; no topology change permitted");active_token.clear();return start_failure::reject("guardianUnavailable");
 }catch(const std::exception&e){log(std::string("lease failed: ")+e.what());return start_failure::reject("displayUnavailable");}}
inline bool bind_created(const SUDOVDA::VIRTUAL_DISPLAY_ADD_OUT& target,const GUID& guid){try{
 if(!owns_current_lease())return false;
 lease_gate gate(active_token);if(!gate.locked||!owns_current_lease())return false;
 auto j=read();j["bound"]=true;
 j["ownedLow"]=target.AdapterLuid.LowPart;j["ownedHigh"]=target.AdapterLuid.HighPart;j["ownedTarget"]=target.TargetId;
 j["guid"]=std::vector<unsigned char>((const unsigned char*)&guid,(const unsigned char*)&guid+sizeof(guid));
 write(j);return true;
 }catch(...){return false;}}
inline bool bind(const std::wstring&name,const GUID&guid){try{
 if(active_token.empty()||!current(active_token))return false;lease_gate gate(active_token);if(!gate.locked||!owns_current_lease())return false;auto j=read();auto current_topology=query();auto found=std::find_if(current_topology.paths.begin(),current_topology.paths.end(),[&](const auto&p){return source_name(p)==name;});if(found==current_topology.paths.end()||!virtual_source(*found))return false;
 j["bound"]=true;j["ownedLow"]=found->targetInfo.adapterId.LowPart;j["ownedHigh"]=found->targetInfo.adapterId.HighPart;j["ownedTarget"]=found->targetInfo.id;
 j["guid"]=std::vector<unsigned char>((const unsigned char*)&guid,(const unsigned char*)&guid+sizeof(guid));write(j);return true;
 }catch(...){return false;}}
// Bounded, read-only receipts make exact release retries idempotent even when
// the runtime observer reaps an empty Desktop while an API wait is unlocked.
inline std::mutex release_receipts_mutex;
inline std::map<std::string,luma::display_owner> release_receipts;
inline std::deque<std::string> release_receipt_order;
inline void remember_release(const std::string&token,const luma::display_owner&owner){
 if(token.empty())return;std::lock_guard lock(release_receipts_mutex);
 if(release_receipts.emplace(token,owner).second)release_receipt_order.push_back(token);
 while(release_receipt_order.size()>32){release_receipts.erase(release_receipt_order.front());release_receipt_order.pop_front();}
}
inline bool released(const std::string&token,const luma::display_owner&owner){
 std::lock_guard lock(release_receipts_mutex);auto it=release_receipts.find(token);return it!=release_receipts.end()&&it->second==owner;
}
inline bool released_session(const std::string&token,const std::string&session,const std::string&app,const std::string&client){
 std::lock_guard lock(release_receipts_mutex);auto it=release_receipts.find(token);return it!=release_receipts.end()&&it->second.session_matches(session,app,client);
}
struct release_ticket {handle process;std::string token;luma::display_owner owner;};
inline std::shared_ptr<release_ticket> pending_release(){
 auto result=std::make_shared<release_ticket>();result->token=active_token;result->owner=active_owner;
 HANDLE copy=nullptr;
 if(child.value&&DuplicateHandle(GetCurrentProcess(),child.value,GetCurrentProcess(),&copy,SYNCHRONIZE,FALSE,0))result->process.reset(copy);
 return result;
}
// Only called after the session lifecycle lock (including outer execute lock)
// is released. A duplicate handle remains valid if another cleanup closes child.
inline void await_release(const std::shared_ptr<release_ticket>&ticket,DWORD timeout){
 if(!ticket)return;auto deadline=GetTickCount64()+timeout;
 if(ticket->process.value)WaitForSingleObject(ticket->process.value,timeout);
 // A restarted recovery belongs to the same lease, but not the old exited
 // child handle. Wait for lease completion too, outside lifecycle locks.
 while(!ticket->token.empty()&&current(ticket->token)&&GetTickCount64()<deadline)Sleep(25);
}
inline bool release_pending(){return !active_token.empty()&&((release_event.value&&WaitForSingleObject(release_event.value,0)==WAIT_OBJECT_0)||(!current(active_token)&&child.value&&WaitForSingleObject(child.value,0)==WAIT_TIMEOUT));}
// Exact optional DPI capture for leave. Caller holds no lifecycle/RTSP lock.
inline void capture_release_preferences(const std::string&token,const luma::display_owner&owner){
 try{lease_gate gate(token);if(!gate.locked||!current(token))return;auto lease=read();
  if(lease.value("sessionID",std::string{})!=owner.session||lease.value("appUUID",std::string{})!=owner.app||lease.value("clientID",std::string{})!=owner.client||lease.value("streamID",std::string{})!=owner.stream)return;
  // Use the immutable lease's own handle, never a mutable runtime handle while
  // unlocked. The gate also excludes guardian restoration during readback.
  handle release(OpenEventW(SYNCHRONIZE,FALSE,event_name(token,L"-release").c_str()));
  if(!release.value||WaitForSingleObject(release.value,0)!=WAIT_TIMEOUT)return;
  remember_user_dpi(lease,query());
 }catch(const std::exception&e){log(std::string("Leave DPI readback unavailable: ")+e.what());}
}
// Caller revalidates the lifecycle fence. No waits, topology query or file I/O.
inline bool signal_release(const std::string&token,const luma::display_owner&owner){
 return token==active_token&&matches_owner(owner)&&release_event.value&&SetEvent(release_event.value)!=0;
}
inline bool finish(const luma::display_owner&owner){
 if(!matches_owner(owner)){log("ignored stale release session="+owner.session+" stream="+owner.stream);return false;}
 if(active_token.empty())return true;
 if(!current(active_token)){if(child.value&&WaitForSingleObject(child.value,0)==WAIT_TIMEOUT)return false;remember_release(active_token,active_owner);active_token.clear();return true;}
 if(!release_event.value)return false;
 try{lease_gate gate(active_token);if(!gate.locked||!current(active_token))return false;if(WaitForSingleObject(release_event.value,0)!=WAIT_OBJECT_0){auto lease=read();remember_user_dpi(lease,query());}}catch(const std::exception&e){log(std::string("DPI preference readback unavailable: ")+e.what());}
 SetEvent(release_event.value);
 // Never block a lifecycle lock. API/preparation callers can wait outside it.
 if(!child.value||WaitForSingleObject(child.value,0)!=WAIT_OBJECT_0)return false;
 DWORD code=1;GetExitCodeProcess(child.value,&code);if(code||current(active_token))return false;
 remember_release(active_token,active_owner);active_token.clear();std::atomic_store(&heartbeat_state,std::shared_ptr<heartbeat_page>{});
 child.reset();ready_event.reset();release_event.reset();streaming_event.reset();disconnected_event.reset();return true;
}
inline int recover_stale(){if(!fs::exists(file()))return 0;try{return guardian(read().at("token").get<std::string>(),true);}catch(...){return 2;}}
inline bool tests_allowed(){wchar_t allowed[8]{};return GetEnvironmentVariableW(L"LUMA_ALLOW_DISPLAY_GUARD_TEST",allowed,8)==1&&allowed[0]==L'1';}
inline int controlled_test(bool freeze=false){
 if(!tests_allowed())return 2;
 if(!begin())return 2;
 handle driver(SUDOVDA::OpenDevice(&SUDOVDA::SUVDA_INTERFACE_GUID));
 if(driver.value==INVALID_HANDLE_VALUE||!SUDOVDA::CheckProtocolCompatible(driver.value)){(void)finish(active_owner);return 2;}
 GUID guid;if(BCryptGenRandom(nullptr,(PUCHAR)&guid,sizeof(guid),BCRYPT_USE_SYSTEM_PREFERRED_RNG)!=0){(void)finish(active_owner);return 2;}
 SUDOVDA::VIRTUAL_DISPLAY_ADD_OUT added{};
 if(!SUDOVDA::AddVirtualDisplay(driver.value,1920,1200,60000,guid,"Luma guard test",active_token.c_str(),added)){(void)finish(active_owner);return 2;}
 wchar_t name[CCHDEVICENAME]{};bool found=false;
 for(int i=0;i<80;i++){if(SUDOVDA::GetAddedDisplayName(added,name)){found=true;break;}Sleep(25);}
 if(!found||!bind(name,guid)){SUDOVDA::RemoveVirtualDisplay(driver.value,guid);(void)finish(active_owner);return 2;}
 auto t=query();auto j=read();auto path=std::find_if(t.paths.begin(),t.paths.end(),[&](const auto&p){return owned(p,j);});
 if(path==t.paths.end()||path->sourceInfo.modeInfoIdx>=t.modes.size()||path->targetInfo.modeInfoIdx>=t.modes.size()){SUDOVDA::RemoveVirtualDisplay(driver.value,guid);(void)finish(active_owner);return 2;}
 DISPLAYCONFIG_PATH_INFO isolated=*path;std::vector<DISPLAYCONFIG_MODE_INFO> modes{t.modes[path->sourceInfo.modeInfoIdx],t.modes[path->targetInfo.modeInfoIdx]};
 isolated.sourceInfo.modeInfoIdx=0;isolated.targetInfo.modeInfoIdx=1;modes[0].sourceMode.position={0,0};
 auto flags=SDC_USE_SUPPLIED_DISPLAY_CONFIG|SDC_ALLOW_CHANGES;
 auto code=SetDisplayConfig(1,&isolated,(UINT32)modes.size(),modes.data(),flags|SDC_VALIDATE);
 if(!code)code=SetDisplayConfig(1,&isolated,(UINT32)modes.size(),modes.data(),flags|SDC_APPLY);
 if(code){log("controlled topology test refused code "+std::to_string(code));SUDOVDA::RemoveVirtualDisplay(driver.value,guid);(void)finish(active_owner);return 2;}
 log("controlled virtual-only topology active; no encoder or game was started "+active_token);
 if(freeze){
  set_streaming(true,active_owner);log("controlled heartbeat active; suspend this owner without terminating it "+active_token);
  for(int i=0;i<240&&current(active_token);i++){heartbeat(active_owner);Sleep(500);}
  (void)finish(active_owner);return 0;
 }
 Sleep(1000);TerminateProcess(GetCurrentProcess(),74);return 74;
}
inline int smoke_test(){if(!tests_allowed())return 2;if(!begin())return 2;log("smoke parent termination; display was not changed "+active_token);TerminateProcess(GetCurrentProcess(),74);return 74;}
}
#endif
