#pragma once
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
#include <windows.h>
#include <bcrypt.h>
// RPC headers define uuid_t as a macro; do not leak it into uuid_util.
#pragma push_macro("uuid_t")
#include <shlobj.h>
#pragma pop_macro("uuid_t")
#include <io.h>
#include <fcntl.h>
#include <tlhelp32.h>
#include <setupapi.h>
#include "luma_start_journal_file.h"
#include <winhttp.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <optional>
#include <vector>
#include <string>
#include <algorithm>
#include <array>
#include <tuple>
#include <cwctype>
#include <memory>
#include <atomic>
#include <map>
#include <deque>
#include <mutex>
#include <nlohmann/json.hpp>
#include "luma_display_guard_policy.h"
#include "luma_display_recovery.h"
#include "luma_display_reboot.h"
#include "luma_display_boot_event.h"
#include "luma_display_admission.h"
#include "luma_display_envelope.h"
#include "luma_start_journal.h"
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
 explicit lease_gate(const std::string&t,DWORD timeout=1000){mutex.reset(CreateMutexW(nullptr,FALSE,event_name(t,L"-operation").c_str()));if(mutex.value){auto reason=WaitForSingleObject(mutex.value,timeout);locked=reason==WAIT_OBJECT_0||reason==WAIT_ABANDONED;}}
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
 display_admission::gate admission(root());if(!admission.enter(1000)||!current(t))return;
 auto temporary=recovery_file();temporary+=L".tmp";
 {std::ofstream out(temporary);out<<json{{"token",t},{"state",state},{"attempt",attempt},{"tick",GetTickCount64()}}.dump();out.flush();if(!out)return;}
 if(current(t))MoveFileExW(temporary.c_str(),recovery_file().c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH);
 }catch(...) {}}
// Caller holds root admission. Invalidate the previous terminal BEFORE a new
// lease can become visible; a lost successor cannot resurrect old completion.
inline bool write_pending_admission(const std::string&token,const json&lease){try{
 display_admission::require_regular_root(root()/L"config");
 auto attr=GetFileAttributesW(recovery_file().c_str());if(attr!=INVALID_FILE_ATTRIBUTES&&(attr&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY)))return false;
 json pending={{"version",2},{"state","pending"},{"token",token}};
 for(const auto*key:{"sessionID","appUUID","clientID","streamID"})if(lease.contains(key)&&lease[key].is_string())pending[key]=lease[key];
 auto data=pending.dump();auto nonce=new_token();auto temporary=recovery_file();temporary+=L"."+std::wstring(nonce.begin(),nonce.end())+L".tmp";
 {handle out(CreateFileW(temporary.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));if(!out.value||out.value==INVALID_HANDLE_VALUE)return false;
  DWORD written=0;if(!WriteFile(out.value,data.data(),(DWORD)data.size(),&written,nullptr)||written!=data.size()||!FlushFileBuffers(out.value))return false;}
 return MoveFileExW(temporary.c_str(),recovery_file().c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH)!=0;
 }catch(...){return false;}}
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
// The existing scoped-start cleanup queries an already-retired lease after the
// guardian exits. Keep that legacy contract untouched until an exact typed
// release receipt is wired through that owner.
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
// Separate candidate path for live, exact lease evidence. Not a replacement
// for legacy scoped cleanup: cross-boot absence remains unknown.
inline display_recovery::target_presence owned_target_presence_bounded(const json&lease){
 if(!lease.value("bound",false))return display_recovery::target_presence::unknown;
 const auto deadline=GetTickCount64()+2000;
 for(int attempt=0;attempt<5;attempt++){
  if(GetTickCount64()>=deadline||!current(lease.at("token").get<std::string>()))return display_recovery::target_presence::unknown;
  UINT32 paths=0,modes=0;
  if(GetDisplayConfigBufferSizes(QDC_ALL_PATHS,&paths,&modes)||
     !display_recovery::bounded_path_counts(paths,modes,sizeof(DISPLAYCONFIG_PATH_INFO),sizeof(DISPLAYCONFIG_MODE_INFO)))return display_recovery::target_presence::unknown;
  const auto path_capacity=paths,mode_capacity=modes;
  topology all;all.paths.resize(paths);all.modes.resize(modes);
  auto code=QueryDisplayConfig(QDC_ALL_PATHS,&paths,all.paths.data(),&modes,all.modes.data(),nullptr);
  if(code==ERROR_INSUFFICIENT_BUFFER||code==ERROR_GEN_FAILURE||code==ERROR_NOT_READY){Sleep(25*(attempt+1));continue;}
  if(code||paths>path_capacity||modes>mode_capacity||GetTickCount64()>=deadline||!current(lease.at("token").get<std::string>()))return display_recovery::target_presence::unknown;
  all.paths.resize(paths);
  const bool found=std::any_of(all.paths.begin(),all.paths.end(),[&](const auto&p){return owned(p,lease);});
  // An adapter LUID can change across boots; path count never proves
  // identity continuity. No current lease field proves that continuity.
  return display_recovery::enumeration_presence(found,false);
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

// A correlated receipt is written only after the existing guardian algorithm
// verified physical recovery and only while the exact lease is current.
inline std::string process_sid(HANDLE process);
inline bool valid_release_binding_for_lease(const json&lease);
inline bool write_restored_receipt(const std::string&t,const std::string&nonce,const json&lease,const BY_HANDLE_FILE_INFORMATION&identity){
 if(!token_valid(nonce)||!current(t)||lease.value("token",std::string{})!=t)return false;
 try {
  json receipt={{"version",2},{"state","restored"},{"nonce",nonce},{"token",t},
   {"terminalScope",{{"version",1},{"rootVolume",identity.dwVolumeSerialNumber},{"rootHigh",identity.nFileIndexHigh},{"rootLow",identity.nFileIndexLow},{"userSID",process_sid(GetCurrentProcess())}}},
   {"retainedDisplayObligations",lease.value("retainedDisplayObligations",json::array())}};
  for(const auto*key:{"sessionID","appUUID","clientID","streamID"})
   if(lease.contains(key)&&lease[key].is_string())receipt[key]=lease[key];
  if(lease.contains("startReleaseBinding")){if(!valid_release_binding_for_lease(lease))return false;receipt["startReleaseBinding"]=lease.at("startReleaseBinding");}
  const auto bytes=receipt.dump();if(bytes.size()>262144)return false;
  auto temporary=recovery_file();temporary+=L"."+std::wstring(nonce.begin(),nonce.end())+L".tmp";
  {
   handle out(CreateFileW(temporary.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));
   if(!out.value||out.value==INVALID_HANDLE_VALUE)return false;
   DWORD written=0;if(!WriteFile(out.value,bytes.data(),(DWORD)bytes.size(),&written,nullptr)||written!=bytes.size()||!FlushFileBuffers(out.value))return false;
  }
  if(!current(t))return false;
  if(!MoveFileExW(temporary.c_str(),recovery_file().c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH))return false;
  return current(t);
 }catch(...){return false;}
}
enum class reboot_result { not_applicable, pending, completed };
inline reboot_result recover_reboot(const json&initial,const std::string&nonce);
inline json reboot_capture(const topology&baseline);
inline bool support_root_and_session(DWORD expected);
inline bool restore(const std::string&t,bool normal,const std::string&receipt_nonce={}){
 for(int attempt=0;attempt<40;attempt++){
  recovery_status(t,"retrying",attempt+1);
  if(!current(t)){log("skip replaced lease "+t);return true;}
  try{
   lease_gate gate(t);if(!gate.locked)throw std::runtime_error("Display lease operation busy");
   if(!current(t))return true;
   auto j=read();if(j.contains("physicalReturnDisposition"))return false;
   auto reboot=recover_reboot(j,receipt_nonce);if(reboot!=reboot_result::not_applicable){if(reboot==reboot_result::pending){recovery_status(t,"pending",attempt+1);log("previous boot recovery pending; exact proof unavailable");}return reboot==reboot_result::completed;}
   handle owner(OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,j.at("pid").get<DWORD>()));bool alive=owner.value&&owner_identity(owner.value,j)&&WaitForSingleObject(owner.value,0)==WAIT_TIMEOUT;
   topology baseline{unpack<DISPLAYCONFIG_PATH_INFO>(j.at("paths")),unpack<DISPLAYCONFIG_MODE_INFO>(j.at("modes"))};auto active=query();bool own=false,foreign=false;
   for(const auto&p:active.paths){if(owned(p,j)){own=true;continue;}bool known=std::any_of(baseline.paths.begin(),baseline.paths.end(),[&](const auto&q){return same_target(p,q);});if(!known||virtual_source(p))foreign=true;}
   auto decision=guard_policy::decide({true,alive,normal,foreign,other_host_busy()||(alive&&stream_active(t)),own,matches(baseline,active)});
   recovery_effects effects{t,j,active,baseline};
   auto result=display_recovery::attempt(decision,effects);
   if(result.physical_verified&&result.dpi==display_recovery::dpi_result::pending)log("physical topology verified; owned DPI restoration remains pending "+t);
   if(result.complete){
    // Existing token gate is held. The root gate is taken only for commit.
    display_admission::gate admission(root());if(!admission.enter(1000)||!current(t))return false;
    auto terminal=display_envelope::finish(j,t);if(!terminal)return false;
    const auto terminalNonce=receipt_nonce.empty()?new_token():receipt_nonce;
    if(!write_restored_receipt(t,terminalNonce,j,admission.identity)||!current(t))return false;
    if(!current(t))return false;
    if(terminal->has_value())write(terminal->value());else if(!fs::remove(file()))return false;
    log("restored "+t);return true;
   }
  }catch(const std::exception&e){log(std::string("recovery retry: ")+e.what());}
  Sleep(attempt==0?500:attempt==1?1000:attempt==2?2000:5000);
 }
 recovery_status(t,"pending",40);
 log("recovery pending; ownership/device state prevented safe restoration "+t);return false;
}
inline int guardian(const std::string&t,bool stale=false,const std::string&receipt_nonce={}){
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
  return restore(t,authorized,receipt_nonce)?0:4;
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
inline bool accepted_terminal_scope(const json&lease);
inline std::optional<json> retire_expired_accepted(const json&lease,const topology&baseline,bool fenced);
inline bool begin(const luma::display_owner&owner={}){try{
 if(!active_token.empty()&&current(active_token)){
  if(release_event.value&&WaitForSingleObject(release_event.value,0)==WAIT_OBJECT_0){bool failed=recovery_failed();retry_recovery();return start_failure::reject(failed?"displayRestoreFailed":"displayRestorePending");}
  if(child.value&&WaitForSingleObject(child.value,0)==WAIT_TIMEOUT){
   if(matches_owner(owner))return true;
   auto old=active_token;lease_gate gate(old);if(!gate.locked||!current(old))return start_failure::reject("displayRestorePending");
   {
    display_admission::gate admission(root());if(!admission.enter(1000)||!current(old))return start_failure::reject("displayRestorePending");
    auto j=read();auto successorToken=new_token();j["token"]=successorToken;save_owner(j,owner);
    if(!write_pending_admission(successorToken,j))throw std::runtime_error("Display admission status could not be committed");
    write(j);active_token=std::move(successorToken);active_owner=owner;
   }
   log("lease transferred session="+owner.session+" stream="+owner.stream+" lease="+active_token);
   if(launch())return true;
   if(release_event.value)SetEvent(release_event.value);retry_recovery();return start_failure::reject("guardianUnavailable");
  }
  retry_recovery();return start_failure::reject(recovery_failed()?"displayRestoreFailed":"displayRestorePending");
 }
 if(fs::exists(file())&&!display_envelope::accepted(read())){bool failed=recovery_failed();retry_recovery();log("previous recovery must finish before a new display lease");return start_failure::reject(failed?"displayRestoreFailed":"displayRestorePending");}
 // The exact prior operation gate remains held through the successor commit.
 // Native's existing managed start caller holds the live journal/session fence;
 // this path never opens a second journal writer or acts on a live predecessor.
 std::optional<json> admittedPrior;std::unique_ptr<lease_gate> priorOperation;
 if(fs::exists(file())){
  admittedPrior=read();if(!accepted_terminal_scope(*admittedPrior))return start_failure::reject("displayRestorePending");
  priorOperation=std::make_unique<lease_gate>(admittedPrior->at("token").get<std::string>());
  if(!priorOperation->locked||read()!=*admittedPrior)return start_failure::reject("displayRestorePending");
 }
 auto baseline=query();for(const auto&p:baseline.paths)if(virtual_source(p)){log("refused baseline containing a foreign virtual display");return start_failure::reject("displayLeaseBusy");}
 if(other_host_busy()){log("another host is busy; display lease refused");return start_failure::reject("anotherHostBusy");}
 {
  display_admission::gate admission(root());if(!admission.enter(1000))return start_failure::reject("displayRestorePending");
  std::optional<json> prior;if(fs::exists(file())){
   prior=read();if(!admittedPrior||*prior!=*admittedPrior||!display_envelope::accepted(*prior)||!accepted_terminal_scope(*prior))return start_failure::reject("displayRestorePending");
   if(!owner.empty()){
    prior=retire_expired_accepted(*prior,baseline,priorOperation&&priorOperation->locked&&admission.locked);
    if(!prior)return start_failure::reject("displayRestorePending");
   }
  }else if(admittedPrior)return start_failure::reject("displayRestorePending");
  active_token=new_token();active_owner=owner;auto start=creation(GetCurrentProcess());if(!start)return start_failure::reject("guardianUnavailable");
  json j={{"version",1},{"token",active_token},{"pid",GetCurrentProcessId()},{"start",start},{"ownerPort",config::sunshine.port},{"bound",false},{"paths",bytes(baseline.paths)},{"modes",bytes(baseline.modes)}};
  save_owner(j,owner);
  DWORD session=0;if(ProcessIdToSessionId(GetCurrentProcessId(),&session)&&support_root_and_session(session)) {
   try{j["rebootRecovery"]=reboot_capture(baseline);}catch(const std::exception&e){log(std::string("automatic reboot identity unavailable: ")+e.what());}
  }
  if(prior){auto next=display_envelope::successor(*prior,j);if(!next)return start_failure::reject("displayRestorePending");j=std::move(*next);}
  if(!write_pending_admission(active_token,j))throw std::runtime_error("Display admission status could not be committed");
  write(j);
 }
 if(launch())return true;
 // No topology change is permitted without readiness. Keep the exact lease
 // and pending status so startup can recover it; never revive an older receipt.
 if(release_event.value)SetEvent(release_event.value);
 log("guardian did not arm; exact lease retained for recovery");active_token.clear();return start_failure::reject("guardianUnavailable");
 }catch(const std::exception&e){log(std::string("lease failed: ")+e.what());return start_failure::reject("displayUnavailable");}}
struct allocation_scope {
 std::string token;lease_gate operation;
 explicit allocation_scope(const std::string&t):token(t),operation(t){}
};
inline std::shared_ptr<allocation_scope> permit_allocation(const GUID&guid){try{
 if(!owns_current_lease())return {};
 auto scope=std::make_shared<allocation_scope>(active_token);
 if(!scope->operation.locked||!current(scope->token))return {};
 auto lease=read();if(display_envelope::accepted(lease))return {};
 auto raw=std::vector<unsigned char>((const unsigned char*)&guid,(const unsigned char*)&guid+sizeof(guid));
 return display_envelope::separate_guid(lease,raw)?scope:std::shared_ptr<allocation_scope>{};
 }catch(...){return {};}}
inline bool bind_created(const SUDOVDA::VIRTUAL_DISPLAY_ADD_OUT& target,const GUID& guid){try{
 if(!owns_current_lease())return false;
 lease_gate gate(active_token);if(!gate.locked||!owns_current_lease())return false;
 auto j=read();auto raw=std::vector<unsigned char>((const unsigned char*)&guid,(const unsigned char*)&guid+sizeof(guid));
 if(!display_envelope::separate_guid(j,raw))return false;
 for(const auto&old:j.value("retainedDisplayObligations",json::array()))if(old.value("bound",false)&&old.at("ownedLow")==target.AdapterLuid.LowPart&&old.at("ownedHigh")==target.AdapterLuid.HighPart&&old.at("ownedTarget")==target.TargetId)return false;
 j["bound"]=true;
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
// Local support command only: accepts a fresh exact user-approved snapshot.
// It never applies display configuration, changes DPI, or touches the driver.
inline std::string hex_sha256(const std::vector<unsigned char>& data){
 const auto digest=display_admission::sha256(data);constexpr char hex[]="0123456789ABCDEF";std::string out;
 for(auto value:digest){out+=hex[value>>4];out+=hex[value&15];}return out;
}
inline bool support_root_and_session(DWORD expected){
 wchar_t local[MAX_PATH]{};if(SHGetFolderPathW(nullptr,CSIDL_LOCAL_APPDATA,nullptr,SHGFP_TYPE_CURRENT,local)!=S_OK)return false;
 auto allowed=fs::path(local)/L"Luma"/L"RemoteTest"/L"PC"/L"Host";
 DWORD session=0;if(!ProcessIdToSessionId(GetCurrentProcessId(),&session)||session!=expected)return false;
 display_admission::require_regular_root(root());return fs::exists(allowed)&&fs::equivalent(root(),allowed);
}
// Decode bytes supplied by the local managed caller. This process does not
// own or open the journal: its caller must keep the native journal-file lock
// and exact Host scope until the observation is consumed.
inline int cold_journal_decode(const std::string&nonce){try{
 DWORD session=0;if(!token_valid(nonce)||!ProcessIdToSessionId(GetCurrentProcessId(),&session)||!support_root_and_session(session))return 2;
 if(_setmode(_fileno(stdin),_O_BINARY)==-1)return 2;
 std::string bytes;bytes.resize(luma::start_intent::disk_limit+1);
 std::cin.read(bytes.data(),(std::streamsize)bytes.size());auto count=std::cin.gcount();
 if(count<0||(std::size_t)count>luma::start_intent::disk_limit||std::cin.bad())return 2;
 bytes.resize((std::size_t)count);
 using result=luma::start_intent::journal::cold_observation;
 auto observed=luma::start_intent::journal::inspect_cold(bytes);
 const char*state=observed==result::empty?"empty":observed==result::terminal?"terminal":observed==result::blocked?"blocked":"unknown";
 std::cout<<json{{"version",1},{"nonce",nonce},{"state",state}}.dump()<<std::endl;return 0;
 }catch(...){return 2;}}
inline std::string lease_file_sha(){
 auto path=file();auto attr=GetFileAttributesW(path.c_str());if(attr==INVALID_FILE_ATTRIBUTES||(attr&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)))return {};
 auto count=fs::file_size(path);if(!count||count>262144)return {};
 std::ifstream f(path,std::ios::binary);std::vector<unsigned char> value((std::istreambuf_iterator<char>(f)),{});
 if(!f||value.size()!=count)return {};return hex_sha256(value);
}
inline std::string active_topology_sha(){
 auto state=query();constexpr char domain[]="LUMA-DISPLAY-SNAPSHOT-V1";
 std::vector<unsigned char> value(domain,domain+sizeof(domain));
 auto add=[&](std::uint32_t n){for(int i=0;i<4;i++)value.push_back((unsigned char)(n>>(8*i)));};
 add((std::uint32_t)state.paths.size());add((std::uint32_t)state.modes.size());
 auto paths=bytes(state.paths),modes=bytes(state.modes);value.insert(value.end(),paths.begin(),paths.end());value.insert(value.end(),modes.begin(),modes.end());
 return hex_sha256(value);
}
inline std::string process_sid(HANDLE process){
 handle token;if(!OpenProcessToken(process,TOKEN_QUERY,&token.value))throw std::runtime_error("Process user unavailable");
 DWORD size=0;GetTokenInformation(token.value,TokenUser,nullptr,0,&size);if(!size||size>65536)throw std::runtime_error("Process user unavailable");
 std::vector<unsigned char> bytes(size);if(!GetTokenInformation(token.value,TokenUser,bytes.data(),size,&size))throw std::runtime_error("Process user unavailable");
 LPWSTR text=nullptr;if(!ConvertSidToStringSidW(((TOKEN_USER*)bytes.data())->User.Sid,&text))throw std::runtime_error("Process user unavailable");
 std::wstring wide(text);LocalFree(text);return std::string(wide.begin(),wide.end());
}
// The record is a historical decision about this exact old restore intent.
// It never certifies today's topology, journal, driver absence or a new lease.
inline bool accepted_terminal_scope(const json&lease){try{
 if(!display_envelope::accepted(lease))return false;
 display_admission::gate rootScope(root());const auto&ri=rootScope.identity;
 return lease.at("acceptedRootVolume").get<DWORD>()==ri.dwVolumeSerialNumber&&lease.at("acceptedRootHigh").get<DWORD>()==ri.nFileIndexHigh&&lease.at("acceptedRootLow").get<DWORD>()==ri.nFileIndexLow&&
  process_sid(GetCurrentProcess())==lease.at("acceptedSID").get<std::string>();
 }catch(...){return false;}}
inline bool old_owner_stopped(const json&lease){
 SetLastError(ERROR_SUCCESS);handle owner(OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,lease.at("pid").get<DWORD>()));
 if(!owner.value)return GetLastError()==ERROR_INVALID_PARAMETER;
 auto state=WaitForSingleObject(owner.value,0);if(state==WAIT_OBJECT_0)return true;
 if(state!=WAIT_TIMEOUT)return false;
 // PID reuse is proven only by two successful, nonzero creation times;
 // inability to query an existing process is never proof that it stopped.
 auto actual=creation(owner.value),recorded=lease.at("start").get<unsigned long long>();
 return actual!=0&&recorded!=0&&actual!=recorded;
}
inline bool write_accepted_terminal(const std::string&t,const json&value){
 try{
  if(!current(t))return false;auto temporary=file();auto nonce=new_token();temporary+=L"."+std::wstring(nonce.begin(),nonce.end())+L".tmp";
  auto data=value.dump();if(data.size()>262144)return false;
  {handle out(CreateFileW(temporary.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));
   if(!out.value||out.value==INVALID_HANDLE_VALUE)return false;DWORD n=0;
   if(!WriteFile(out.value,data.data(),(DWORD)data.size(),&n,nullptr)||n!=data.size()||!FlushFileBuffers(out.value))return false;}
  return current(t)&&MoveFileExW(temporary.c_str(),file().c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH)&&current(t);
 }catch(...){return false;}
}
inline bool no_native_writer(){
 handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0));if(snapshot.value==INVALID_HANDLE_VALUE)return false;
 PROCESSENTRY32W entry{};entry.dwSize=sizeof(entry);if(!Process32FirstW(snapshot.value,&entry))return false;
 do {if(_wcsicmp(entry.szExeFile,L"sunshine.exe")==0||_wcsicmp(entry.szExeFile,L"Apollo.exe")==0){
   handle process(OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,entry.th32ProcessID));
   if(!process.value||WaitForSingleObject(process.value,0)!=WAIT_OBJECT_0)return false;
  }}while(Process32NextW(snapshot.value,&entry));
 return GetLastError()==ERROR_NO_MORE_FILES;
}
inline bool owned_journal_location(){try{
 auto conf=root()/L"config"/L"host.conf";auto attrs=GetFileAttributesW(conf.c_str());if(attrs==INVALID_FILE_ATTRIBUTES||(attrs&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))||fs::file_size(conf)>65536)return false;
 std::ifstream input(conf);if(!input)return false;std::string line,value;int count=0;
 auto trim=[](std::string v){auto first=v.find_first_not_of(" \t\r");if(first==std::string::npos)return std::string{};return v.substr(first,v.find_last_not_of(" \t\r")-first+1);};
 while(std::getline(input,line)){auto equal=line.find('=');if(equal!=std::string::npos&&trim(line.substr(0,equal))=="file_state"){count++;value=trim(line.substr(equal+1));}}
 if(count!=1||value.empty())return false;
 const auto actual=fs::absolute(fs::u8path(value)).lexically_normal().wstring(),expected=(root()/L"config"/L"state.json").lexically_normal().wstring();
 return CompareStringOrdinal(actual.c_str(),(int)actual.size(),expected.c_str(),(int)expected.size(),TRUE)==CSTR_EQUAL;
 }catch(...){return false;}}
inline bool reboot_virtual_absent();
inline luma::start_intent::journal::reboot_scope reboot_journal_scope(const json&lease);
inline int accept_session(bool legacy_reboot=false){
 auto reject=[](const char*reason,int code=4){std::cerr<<json{{"outcome","blocked"},{"reason",reason}}.dump()<<std::endl;return code;};
 try{
 DWORD session=0;if(!ProcessIdToSessionId(GetCurrentProcessId(),&session)||!support_root_and_session(session))return reject("wrongTestRootOrSession",2);
 display_admission::require_regular_root(root()/L"config");
 auto sid=process_sid(GetCurrentProcess());auto initial=read();
 auto observedBoot=legacy_reboot?display_reboot::read_boot():display_reboot::boot{};
 if(legacy_reboot&&(initial.contains("rebootRecovery")||!display_reboot::legacy_allowed({observedBoot,initial.at("start").get<std::uint64_t>(),creation(GetCurrentProcess()),true,true,true,true,reboot_virtual_absent()})))return reject("legacyPriorBootNotProven");
 if(!owned_journal_location())return reject("unownedJournalRoot");
 if(!old_owner_stopped(initial)||!no_native_writer()||other_host_busy())return reject("hostWriterActiveOrUnknown");
 const auto leaseHash=lease_file_sha(),snapshot=active_topology_sha();if(leaseHash.empty()||snapshot.empty())return reject("snapshotUnavailable");
 std::cout<<json{{"leaseSHA256",leaseHash},{"snapshotSHA256",snapshot},{"session",session}}.dump()<<std::endl;
 std::string input;for(int i=0;i<4096;i++){int c=std::cin.get();if(c=='\n'||c==EOF)break;input.push_back((char)c);}if(input.size()>=4096)return reject("invalidConfirmation",2);
 auto confirm=json::parse(input);if(confirm.value("accept",false)!=true||confirm.value("leaseSHA256",std::string{})!=leaseHash||confirm.value("snapshotSHA256",std::string{})!=snapshot)return reject("confirmationMismatch",2);
 if(!support_root_and_session(session)||process_sid(GetCurrentProcess())!=sid||!owned_journal_location())return reject("scopeChanged");
 // Same process, OS user and session from probe to commit: a command recorded
 // before reboot cannot be replayed in a different process lifetime.
 const auto name=L"Local\\LumaHostServing-"+std::wstring(sid.begin(),sid.end())+L"-"+std::to_wstring(session);
 handle serving(CreateMutexW(nullptr,FALSE,name.c_str()));if(!serving.value)return reject("channelFenceUnavailable");
 auto wait=WaitForSingleObject(serving.value,0);if(wait==WAIT_ABANDONED){ReleaseMutex(serving.value);return reject("abandonedChannelFence");}if(wait!=WAIT_OBJECT_0)return reject("channelBusy");
 struct release {HANDLE value;~release(){if(value)ReleaseMutex(value);}} releaseServing{serving.value};
 {
  luma::start_intent::journal_file journal(root()/L"config");std::string data;if(!journal.read(data))return reject("journalWriterActiveOrUnknown");
  using state=luma::start_intent::journal::cold_observation;auto journalState=luma::start_intent::journal::inspect_cold(data);
  std::optional<std::string> recovered;
  if(legacy_reboot){recovered=luma::start_intent::journal::reconcile_reboot(data,reboot_journal_scope(initial));if(!recovered)return reject("journalScopeNotRecoverable");}
  else if(journalState!=state::empty&&journalState!=state::terminal)return reject("journalNotTerminal");
  const auto t=initial.at("token").get<std::string>();lease_gate tokenGate(t);if(!tokenGate.locked)return reject("leaseBusy");
  display_admission::gate admission(root());if(!admission.enter(1000)||!current(t))return reject("leaseReplaced");
  auto exact=read();if(!old_owner_stopped(exact)||!no_native_writer()||lease_file_sha()!=leaseHash||active_topology_sha()!=snapshot)return reject("scopeOrSnapshotChanged");
  if(legacy_reboot){auto now=display_reboot::read_boot();if(now.record!=observedBoot.record||now.time!=observedBoot.time||
      !display_reboot::legacy_allowed({now,exact.at("start").get<std::uint64_t>(),creation(GetCurrentProcess()),true,lease_file_sha()==leaseHash,active_topology_sha()==snapshot,no_native_writer()&&old_owner_stopped(exact),reboot_virtual_absent()}))return reject("legacyScopeChanged");}
  auto scope=json{{"acceptedScopeVersion",1},{"acceptedLeaseSHA256",leaseHash},{"acceptedSession",session},{"acceptedSID",sid},{"acceptedProofPID",GetCurrentProcessId()},{"acceptedProofStart",creation(GetCurrentProcess())},{"acceptedRootVolume",admission.identity.dwVolumeSerialNumber},{"acceptedRootHigh",admission.identity.nFileIndexHigh},{"acceptedRootLow",admission.identity.nFileIndexLow}};
  auto accepted=display_envelope::accept_current(exact,t,snapshot,scope);if(!accepted||!accepted_terminal_scope(*accepted))return reject("acceptanceCommitFailed");
  if(legacy_reboot&&recovered&&*recovered!=data&&!journal.write(*recovered))return reject("journalCommitFailed");
  if(!write_accepted_terminal(t,*accepted))return reject("acceptanceCommitFailed");
 }
 if(!ReleaseMutex(serving.value))return reject("channelReleaseFailed");releaseServing.value=nullptr;
 std::cout<<json{{"outcome","userAcceptedCurrentLayout"}}.dump()<<std::endl;
 // The authorized action has committed. Its historical disposition stays
 // in the same lease after this process exits; future work needs fresh proof.
 return 0;
 }catch(...){return reject("acceptanceUnavailable",2);}}
// Reboot recovery uses this guardian's existing private Test root and journal.
// It is deliberately unavailable to daily roots and unknown/legacy auto-cases.
inline std::string reboot_utf8(std::wstring value){
 std::transform(value.begin(),value.end(),value.begin(),::towupper);
 auto n=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,value.data(),(int)value.size(),nullptr,0,nullptr,nullptr);if(n<=0)throw std::runtime_error("Display identity encoding unavailable");
 std::string out(n,'\0');if(WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,value.data(),(int)value.size(),out.data(),n,nullptr,nullptr)!=n)throw std::runtime_error("Display identity encoding changed");return out;
}
inline std::string reboot_adapter(const DISPLAYCONFIG_PATH_INFO&p){
 DISPLAYCONFIG_ADAPTER_NAME info{};info.header={DISPLAYCONFIG_DEVICE_INFO_GET_ADAPTER_NAME,sizeof(info),p.targetInfo.adapterId,0};
 if(DisplayConfigGetDeviceInfo(&info.header)||!info.adapterDevicePath[0])throw std::runtime_error("Display adapter identity unavailable");return reboot_utf8(info.adapterDevicePath);
}
inline display_reboot::device reboot_device(const DISPLAYCONFIG_PATH_INFO&p){
 DISPLAYCONFIG_TARGET_DEVICE_NAME info{};info.header={DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME,sizeof(info),p.targetInfo.adapterId,p.targetInfo.id};
 if(DisplayConfigGetDeviceInfo(&info.header)||!info.monitorDevicePath[0])throw std::runtime_error("Physical monitor identity unavailable");
 return {reboot_adapter(p),reboot_utf8(info.monitorDevicePath),(std::uint64_t)(DWORD)p.targetInfo.adapterId.HighPart<<32|p.targetInfo.adapterId.LowPart,p.targetInfo.id,p.sourceInfo.id};
}
inline std::optional<std::string> reboot_monitor_identity(const std::string& monitor) {
 const auto wide_path = fs::u8path(monitor).wstring();
 struct device_set {
  HDEVINFO handle = SetupDiCreateDeviceInfoList(nullptr, nullptr);
  ~device_set() { if (handle != INVALID_HANDLE_VALUE) SetupDiDestroyDeviceInfoList(handle); }
 } devices;
 if (devices.handle == INVALID_HANDLE_VALUE) return {};
 SP_DEVICE_INTERFACE_DATA interface_data{};
 interface_data.cbSize = sizeof(interface_data);
 if (!SetupDiOpenDeviceInterfaceW(devices.handle, wide_path.c_str(), 0, &interface_data)) return {};
 SP_DEVINFO_DATA device{};
 device.cbSize = sizeof(device);
 DWORD required = 0;
 if (SetupDiGetDeviceInterfaceDetailW(devices.handle, &interface_data, nullptr, 0, &required, &device) ||
     GetLastError() != ERROR_INSUFFICIENT_BUFFER) return {};
 const auto key = SetupDiOpenDevRegKey(devices.handle, &device, DICS_FLAG_GLOBAL, 0, DIREG_DEV, KEY_QUERY_VALUE);
 if (key == INVALID_HANDLE_VALUE) return {};
 std::array<unsigned char, 4096> edid{};
 DWORD size = static_cast<DWORD>(edid.size());
 const auto read = RegGetValueW(key, nullptr, L"EDID", RRF_RT_REG_BINARY, nullptr, edid.data(), &size);
 RegCloseKey(key);
 if (read != ERROR_SUCCESS || size < 128) return {};
 constexpr std::array<unsigned char, 8> header = {0, 255, 255, 255, 255, 255, 255, 0};
 if (!std::equal(header.begin(), header.end(), edid.begin())) return {};
 unsigned int checksum = 0;
 for (size_t i = 0; i < 128; ++i) checksum += edid[i];
 if ((checksum & 255) != 0 || (edid[8] == 0 && edid[9] == 0)) return {};
 const auto serial = edid.begin() + 12;
 if (std::all_of(serial, serial + 4, [](auto b) { return b == 0; }) ||
     std::all_of(serial, serial + 4, [](auto b) { return b == 255; })) return {};
 constexpr char hex[] = "0123456789ABCDEF";
 std::string identity;
 for (size_t i = 8; i < 16; ++i) {
  identity += hex[edid[i] >> 4];
  identity += hex[edid[i] & 15];
 }
 return identity;
}
inline json reboot_capture(const topology&baseline){
 const auto boot=display_reboot::read_boot();if(!boot.record||!boot.time||baseline.paths.empty()||baseline.paths.size()>16)throw std::runtime_error("Reboot baseline unavailable");
 json devices=json::array();std::set<std::pair<DWORD,UINT32>> sources;
 std::vector<display_reboot::device> keys;
 for(const auto&p:baseline.paths){
  if(virtual_source(p)||!sources.emplace(p.sourceInfo.adapterId.LowPart,p.sourceInfo.id).second)throw std::runtime_error("Cloned/virtual reboot baseline unavailable");
  auto d=reboot_device(p);keys.push_back(d);
  json saved={{"adapter",d.adapter},{"monitor",d.monitor}};
  if (auto identity=reboot_monitor_identity(d.monitor)) saved["hardwareIdentity"]=*identity;
  devices.push_back(std::move(saved));
 }
 if(!display_reboot::match_devices(keys,keys))throw std::runtime_error("Physical identities ambiguous");
 return {{"version",1},{"bootRecord",boot.record},{"bootTime",boot.time},{"physical",devices}};
}
inline topology reboot_all_paths(){
 const auto deadline=GetTickCount64()+2000;
 for(int attempt=0;attempt<5&&GetTickCount64()<deadline;attempt++){
  UINT32 paths=0,modes=0;if(GetDisplayConfigBufferSizes(QDC_ALL_PATHS,&paths,&modes)||!display_recovery::bounded_path_counts(paths,modes,sizeof(DISPLAYCONFIG_PATH_INFO),sizeof(DISPLAYCONFIG_MODE_INFO)))throw std::runtime_error("Bounded all-path query unavailable");
  topology all;all.paths.resize(paths);all.modes.resize(modes);const auto pc=paths,mc=modes;
  auto code=QueryDisplayConfig(QDC_ALL_PATHS,&paths,all.paths.data(),&modes,all.modes.data(),nullptr);
  if(code==ERROR_INSUFFICIENT_BUFFER||code==ERROR_GEN_FAILURE||code==ERROR_NOT_READY){Sleep(25*(attempt+1));continue;}
  if(code||paths>pc||modes>mc||GetTickCount64()>=deadline)throw std::runtime_error("All-path query changed");all.paths.resize(paths);all.modes.resize(modes);return all;
 }
 throw std::runtime_error("All-path query did not stabilize");
}
inline bool reboot_layout_matches(const topology&expected,const topology&actual){
 if(!matches(expected,actual))return false;
 for(const auto&p:expected.paths){auto found=std::find_if(actual.paths.begin(),actual.paths.end(),[&](const auto&q){return same_target(p,q);});
  if(found==actual.paths.end()||p.targetInfo.rotation!=found->targetInfo.rotation||p.targetInfo.scaling!=found->targetInfo.scaling)return false;
 }
 return true;
}
inline bool reboot_virtual_absent(){
 // ALL_PATHS contains possible outputs on installed adapters, including an
 // unplugged VDD. Only a positively unavailable, inactive, non-forced target
 // may be ignored; transient active paths and unknown status stay pending.
 const auto all=reboot_all_paths();if(all.paths.empty())return false;
 for(const auto&p:all.paths){
  const auto adapter=reboot_adapter(p);if(adapter.empty())return false;
  if(adapter.rfind("\\\\?\\PCI#",0)==0)continue;
  if(p.targetInfo.targetAvailable||(p.flags&DISPLAYCONFIG_PATH_ACTIVE)||
     (p.targetInfo.statusFlags&~(UINT32)DISPLAYCONFIG_TARGET_FORCIBLE))return false;
 }
 return true;
}
// Called only inside begin's exact predecessor operation + root admission
// gates. The output and its successor are published by one existing lease write.
inline std::optional<json> retire_expired_accepted(const json&lease,const topology&baseline,bool fenced){try{
 DWORD session=0;
 if(!fenced||!ProcessIdToSessionId(GetCurrentProcessId(),&session)||!support_root_and_session(session)||!owned_journal_location()||!accepted_terminal_scope(lease))return std::nullopt;
 const auto now=display_reboot::read_boot();
 display_reboot::resource_evidence proof{now,lease.at("start").get<std::uint64_t>(),creation(GetCurrentProcess()),true,old_owner_stopped(lease),true,true,false,true};
 // Same-boot and unknown evidence keep the original obligations untouched.
 proof.virtual_absent=true;if(!display_reboot::resource_expired(proof))return lease;
 const auto snapshot=active_topology_sha();if(snapshot.empty()||!matches(baseline,query())||other_host_busy())return std::nullopt;
 proof.virtual_absent=reboot_virtual_absent();
 const auto checked=display_reboot::read_boot();
 proof.lease_stable=current(lease.at("token").get<std::string>())&&read()==lease;
 proof.snapshot_stable=active_topology_sha()==snapshot&&matches(baseline,query());
 proof.scope=accepted_terminal_scope(lease)&&support_root_and_session(session)&&owned_journal_location()&&checked.record==now.record&&checked.time==now.time;
 proof.owner_stopped=old_owner_stopped(lease);proof.fenced=fenced&&!other_host_busy();
 auto retired=display_envelope::retire_absent_resource(lease,proof);
 if(!retired)return std::nullopt;
 return retired;
 }catch(...){return std::nullopt;}}
// This identity is captured by the native journal owner under the end fence.
using release_binding=luma::start_intent::journal::release_binding;
using release_completion=luma::start_intent::journal::release_completion;
inline json release_binding_json(const release_binding&b,bool completed,bool preserved){
 return {{"version",1},{"operationID",b.operation},{"operationRevision",b.operation_revision},{"resultRevision",b.result_revision},
 {"clientID",b.client},{"sessionID",b.session},{"appUUID",b.app},{"streamID",b.stream},{"leaseID",b.lease},
 {"completed",completed},{"gamePreserved",preserved}};
}
inline std::optional<release_completion> decode_release_binding(const json&value){try{
 if(!value.is_object()||value.size()!=11||!value.at("version").is_number_integer()||value.at("version")!=1||!value.at("completed").is_boolean()||!value.at("gamePreserved").is_boolean())return {};
 for(const auto*key:{"operationRevision","resultRevision"}){
  const auto limit=std::string(key)=="operationRevision"?2147483647ULL:2147483646ULL;
  if(!value.at(key).is_number_integer()||value.at(key).get<std::uint64_t>()==0||value.at(key).get<std::uint64_t>()>limit)return {};
 }
 release_binding b{value.at("clientID"),value.at("operationID"),value.at("sessionID"),value.at("appUUID"),value.at("streamID"),value.at("leaseID"),
 value.at("operationRevision").get<std::int32_t>(),value.at("resultRevision").get<std::int32_t>()};
 if(!luma::start_intent::journal::valid_release_binding(b))return {};
 return release_completion{b,value.at("completed").get<bool>(),value.at("gamePreserved").get<bool>(),false,false,false};
 }catch(...){return {};}}
inline bool release_identity(const json&lease,const release_binding&b){try{
 return lease.at("token")==b.lease&&lease.at("sessionID")==b.session&&lease.at("appUUID")==b.app&&lease.at("clientID")==b.client&&lease.at("streamID")==b.stream;
 }catch(...){return false;}}
inline bool valid_release_binding_for_lease(const json&lease){try{
 auto binding=decode_release_binding(lease.at("startReleaseBinding"));return binding&&release_identity(lease,binding->binding);
 }catch(...){return false;}}
inline bool same_release_binding(const release_binding&a,const release_binding&b){return
 a.client==b.client&&a.operation==b.operation&&a.session==b.session&&a.app==b.app&&a.stream==b.stream&&a.lease==b.lease&&
 a.operation_revision==b.operation_revision&&a.result_revision==b.result_revision;}
inline bool regular_release_file(const fs::path&path){
 auto attr=GetFileAttributesW(path.c_str());if(attr==INVALID_FILE_ATTRIBUTES||(attr&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)))return false;
 auto count=fs::file_size(path);return count>0&&count<=262144;
}
inline bool attach_release_binding(const release_binding&b,bool completed=false,bool preserved=false){try{
 if(!luma::start_intent::journal::valid_release_binding(b))return false;
 const luma::display_owner owner{b.session,b.app,b.client,b.stream};
 if(!current(b.lease))return released(b.lease,owner); // live memory only; never creates a durable legacy proof
 lease_gate operation(b.lease);if(!operation.locked)return false;
 display_admission::gate admission(root());if(!admission.enter(1000)||!current(b.lease)||!regular_release_file(file()))return false;
 auto lease=read();if(!release_identity(lease,b))return false;
 if(lease.contains("startReleaseBinding")){
  auto previous=decode_release_binding(lease.at("startReleaseBinding"));if(!previous||!same_release_binding(previous->binding,b))return false;
  if(previous->completed)return completed?previous->game_preserved==preserved:true;
 }
 lease["startReleaseBinding"]=release_binding_json(b,completed,preserved);write(lease);return true;
 }catch(...){return false;}}
struct completed_release_pin {
 std::unique_ptr<lease_gate> operation;std::unique_ptr<display_admission::gate> admission;
 handle config_directory,receipt_file;release_completion proof;
};
inline bool no_other_native_writer(){
 handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0));if(snapshot.value==INVALID_HANDLE_VALUE)return false;
 PROCESSENTRY32W entry{};entry.dwSize=sizeof(entry);if(!Process32FirstW(snapshot.value,&entry))return false;
 do {if(entry.th32ProcessID!=GetCurrentProcessId()&&(_wcsicmp(entry.szExeFile,L"sunshine.exe")==0||_wcsicmp(entry.szExeFile,L"Apollo.exe")==0)){
  handle process(OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,entry.th32ProcessID));
  if(!process.value||WaitForSingleObject(process.value,0)!=WAIT_OBJECT_0)return false;
 }}while(Process32NextW(snapshot.value,&entry));return GetLastError()==ERROR_NO_MORE_FILES;
}
// Nonblocking acquisition: guardian progress is never awaited under these pins.
// Worker waits occur outside; journal's existing writer retains this short pin
// only through its final revalidation, atomic persist and publication.
inline std::shared_ptr<completed_release_pin> pin_completed_release(std::optional<release_binding>expected={},bool live_success=false,bool preserved=false){try{
 DWORD session=0;if(!ProcessIdToSessionId(GetCurrentProcessId(),&session)||!support_root_and_session(session)||!owned_journal_location())return {};
 display_admission::require_regular_root(root()/L"config");if(!regular_release_file(recovery_file()))return {};
 json initial;{std::ifstream input(recovery_file());input>>initial;}
 if(!no_other_native_writer())return {};
 if(!initial.at("version").is_number_integer()||initial.at("version")!=2||initial.at("state")!="restored"||!token_valid(initial.at("token").get<std::string>())||!token_valid(initial.at("nonce").get<std::string>()))return {};
 std::optional<release_completion> decoded;
 if(initial.contains("startReleaseBinding")){decoded=decode_release_binding(initial.at("startReleaseBinding"));if(!decoded)return {};}
 if(expected){
  if(!luma::start_intent::journal::valid_release_binding(*expected)||!release_identity(initial,*expected))return {};
  if(decoded&&!same_release_binding(decoded->binding,*expected))return {};
  // A live callback's exact memory receipt cannot survive a process restart.
  if(!live_success||(!decoded&&!released(expected->lease,{expected->session,expected->app,expected->client,expected->stream})))return {};
 }else{
  if(!decoded||!decoded->completed||!release_identity(initial,decoded->binding)||!no_other_native_writer())return {};
  expected=decoded->binding;preserved=decoded->game_preserved;
 }
 auto pin=std::make_shared<completed_release_pin>();pin->operation=std::make_unique<lease_gate>(expected->lease,0);
 if(!pin->operation->locked)return {};
 pin->admission=std::make_unique<display_admission::gate>(root());if(!pin->admission->enter(0))return {};
 pin->config_directory.reset(CreateFileW((root()/L"config").c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
 BY_HANDLE_FILE_INFORMATION config_identity{};
 if(!pin->config_directory.value||pin->config_directory.value==INVALID_HANDLE_VALUE||!GetFileInformationByHandle(pin->config_directory.value,&config_identity)||!(config_identity.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)||(config_identity.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))return {};
 pin->receipt_file.reset(CreateFileW(recovery_file().c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
 if(!pin->receipt_file.value||pin->receipt_file.value==INVALID_HANDLE_VALUE||!regular_release_file(recovery_file()))return {};
 json exact;{std::ifstream input(recovery_file());input>>exact;}if(exact!=initial)return {};
 const auto&scope=exact.at("terminalScope");const auto&id=pin->admission->identity;
 for(const auto*key:{"rootVolume","rootHigh","rootLow"})if(!scope.at(key).is_number_unsigned())return {};
 if(!scope.at("version").is_number_integer()||scope.at("version")!=1||scope.at("rootVolume").get<std::uint64_t>()!=id.dwVolumeSerialNumber||scope.at("rootHigh").get<std::uint64_t>()!=id.nFileIndexHigh||scope.at("rootLow").get<std::uint64_t>()!=id.nFileIndexLow||scope.at("userSID")!=process_sid(GetCurrentProcess()))return {};
 auto carried=exact.value("retainedDisplayObligations",json::array());
 auto terminal=display_envelope::finish(json{{"token",expected->lease},{"retainedDisplayObligations",carried}},expected->lease);if(!terminal)return {};
 if(terminal->has_value()){
  if(!regular_release_file(file())||read()!=terminal->value()||!accepted_terminal_scope(terminal->value()))return {};
 }else if(fs::exists(file()))return {};
 // Process/quiescence checks are local and bounded: no network I/O under
 // the root/operation pin or journal writer.
 if(!reboot_virtual_absent()||!no_other_native_writer())return {};
 pin->proof={*expected,true,preserved,false,false,false};return pin;
 }catch(...){return {};}}
inline bool reboot_remove_owned(const json&lease){
 if(reboot_virtual_absent())return true; // Positive current-adapter enumeration, not old tuple absence.
 if(!lease.value("bound",false))return false;
 const auto raw=lease.at("guid").get<std::vector<unsigned char>>();if(raw.size()!=sizeof(GUID))return false;
 GUID guid;memcpy(&guid,raw.data(),sizeof(guid));handle driver(SUDOVDA::OpenDevice(&SUDOVDA::SUVDA_INTERFACE_GUID));
 if(!driver.value||driver.value==INVALID_HANDLE_VALUE||!SUDOVDA::CheckProtocolCompatible(driver.value))return false;
 if(!SUDOVDA::RemoveVirtualDisplay(driver.value,guid))return false;
 const auto deadline=GetTickCount64()+2000;for(int i=0;i<20&&GetTickCount64()<deadline;i++){if(reboot_virtual_absent())return true;Sleep(50);}return false;
}
inline topology reboot_remap(const json&lease){
 const auto&meta=lease.at("rebootRecovery");if(meta.at("version")!=1||!meta.at("physical").is_array())throw std::runtime_error("Reboot identity metadata invalid");
 topology old{unpack<DISPLAYCONFIG_PATH_INFO>(lease.at("paths")),unpack<DISPLAYCONFIG_MODE_INFO>(lease.at("modes"))};
 std::vector<display_reboot::device> saved;
 std::vector<std::string> saved_hardware;
 for(const auto&d:meta.at("physical")){
  saved.push_back({d.at("adapter").get<std::string>(),d.at("monitor").get<std::string>()});
  saved_hardware.push_back(d.value("hardwareIdentity", std::string{}));
 }
 if(old.paths.size()!=saved.size()||!display_reboot::match_devices(saved,saved))throw std::runtime_error("Reboot baseline is invalid");
 const auto all=reboot_all_paths(),active=query();std::vector<DISPLAYCONFIG_PATH_INFO> selected;
 std::set<std::tuple<LONG,DWORD,UINT32>> sources;
 const auto source_key=[](const DISPLAYCONFIG_PATH_INFO& path) {
  const auto& source=path.sourceInfo;
  return std::tuple{source.adapterId.HighPart,source.adapterId.LowPart,source.id};
 };
 std::map<std::string, std::optional<std::string>> identities;
 const auto hardware_identity = [&](const std::string& path) -> const std::optional<std::string>& {
  auto [entry, inserted] = identities.try_emplace(path);
  if (inserted) entry->second = reboot_monitor_identity(path);
  return entry->second;
 };
 for(size_t i=0;i<saved.size();++i){
  const auto& d=saved[i];
  std::optional<DISPLAYCONFIG_PATH_INFO> chosen;
  const auto pick = [&](bool require_saved_adapter, auto matches_monitor) {
   // Prefer active sources. Reject multiple matching targets even if one
   // target's source is already used by another saved monitor.
   std::optional<DISPLAYCONFIG_PATH_INFO> matching_target;
   for(const auto*set:{&active,&all})for(const auto&p:set->paths){
    if(!p.targetInfo.targetAvailable||virtual_source(p))continue;
    const auto key=reboot_device(p);
    if(require_saved_adapter&&key.adapter!=d.adapter)continue;
    if(!matches_monitor(key.monitor))continue;
    if(matching_target&&!same_target(*matching_target,p))throw std::runtime_error("Stable monitor identity ambiguous");
    matching_target=p;
    if(!chosen&&!sources.count(source_key(p)))chosen=p;
   }
  };
  const auto& persisted=saved_hardware[i];
  pick(true,[&](const std::string& monitor) {
   if (monitor!=d.monitor) return false;
   if (persisted.empty()) return true;
   const auto& current=hardware_identity(monitor);
   return current && *current==persisted;
  });
  if(!chosen){
   const auto identity=persisted.empty()?hardware_identity(d.monitor):std::optional<std::string>{persisted};
   if(identity) pick(false,[&](const std::string& monitor) { return hardware_identity(monitor)==identity; });
  }
  if(!chosen)throw std::runtime_error("Saved physical monitor unavailable");
  if(std::any_of(selected.begin(), selected.end(), [&](const auto& p) { return same_target(p, *chosen); }))
   throw std::runtime_error("Saved monitors map to the same target");
  sources.emplace(source_key(*chosen));selected.push_back(*chosen);
 }
 // A new physical monitor or any foreign virtual active path is not ours to disable.
 for(const auto&p:active.paths){
  if(virtual_source(p))continue;
  if(std::none_of(selected.begin(),selected.end(),[&](const auto& target){return same_target(p,target);}))
   throw std::runtime_error("Foreign active display prevents reboot restore");
 }
 topology result;
 for(std::size_t i=0;i<old.paths.size();i++){
  const auto&before=old.paths[i];auto path=selected[i];auto si=before.sourceInfo.modeInfoIdx,ti=before.targetInfo.modeInfoIdx;
  if(si>=old.modes.size()||ti>=old.modes.size()||old.modes[si].infoType!=DISPLAYCONFIG_MODE_INFO_TYPE_SOURCE||old.modes[ti].infoType!=DISPLAYCONFIG_MODE_INFO_TYPE_TARGET)throw std::runtime_error("Saved display modes invalid");
  auto source=old.modes[si],target=old.modes[ti];source.adapterId=path.sourceInfo.adapterId;source.id=path.sourceInfo.id;target.adapterId=path.targetInfo.adapterId;target.id=path.targetInfo.id;
  path.sourceInfo.modeInfoIdx=(UINT32)result.modes.size();result.modes.push_back(source);path.targetInfo.modeInfoIdx=(UINT32)result.modes.size();result.modes.push_back(target);
  path.targetInfo.rotation=before.targetInfo.rotation;path.targetInfo.scaling=before.targetInfo.scaling;path.targetInfo.refreshRate=before.targetInfo.refreshRate;path.targetInfo.scanLineOrdering=before.targetInfo.scanLineOrdering;path.flags=before.flags;
  result.paths.push_back(path);
 }
 return result;
}
inline luma::start_intent::journal::reboot_scope reboot_journal_scope(const json&lease){
 return {lease.at("clientID").get<std::string>(),lease.at("sessionID").get<std::string>(),lease.at("appUUID").get<std::string>(),lease.at("streamID").get<std::string>(),lease.at("token").get<std::string>(),true,true,true,true};
}
inline bool reboot_fenced(const json&lease,display_reboot::boot expected){
 DWORD session=0;if(!ProcessIdToSessionId(GetCurrentProcessId(),&session)||!support_root_and_session(session)||!current(lease.at("token").get<std::string>())||read()!=lease||!owned_journal_location()||!old_owner_stopped(lease)||!no_native_writer()||other_host_busy())return false;
 const auto now=display_reboot::read_boot();return now.record==expected.record&&now.time==expected.time;
}
struct reboot_effects {
 json&lease;const std::string&token;const std::string&nonce;display_reboot::boot boot;luma::start_intent::journal_file&journal;std::string original,settled;topology baseline;
 bool fenced(){return reboot_fenced(lease,boot);}
 bool prepare_physical(){if(!fenced())return false;baseline=reboot_remap(lease);
  return SetDisplayConfig((UINT32)baseline.paths.size(),baseline.paths.data(),(UINT32)baseline.modes.size(),baseline.modes.data(),SDC_USE_SUPPLIED_DISPLAY_CONFIG|SDC_ALLOW_CHANGES|SDC_VALIDATE)==ERROR_SUCCESS;
 }
 bool remove_virtual(){return fenced()&&reboot_remove_owned(lease);}
 bool restore_physical(){if(!fenced()||!reboot_virtual_absent())return false;baseline=reboot_remap(lease);if(reboot_layout_matches(baseline,query()))return true;recovery_effects physical{token,lease,baseline,baseline};return physical.restore_physical();}
 bool verify_physical(){return fenced()&&reboot_layout_matches(baseline,query())&&reboot_virtual_absent();}
 bool settle_journal(){
  if(!verify_physical())return false;std::string currentBytes;if(!journal.read(currentBytes)||currentBytes!=original)return false;
  auto clean=luma::start_intent::journal::reconcile_reboot(original,reboot_journal_scope(lease));if(!clean)return false;
  settled=*clean;if(settled!=original&&!journal.write(settled))return false;return true;
 }
 bool commit_display(){
  if(!verify_physical())return false;std::string check;if(!journal.read(check)||check!=settled)return false;
  display_admission::gate admission(root());if(!admission.enter(1000)||!current(token))return false;
  const auto exact=read();if(exact.at("start")!=lease.at("start")||exact.at("pid")!=lease.at("pid")||exact.value("rebootRecovery",json{})!=lease.value("rebootRecovery",json{}))return false;
  if(lease.contains("dpi")){lease["dpi"]["dirty"]=false;lease["dpi"]["result"]="retired_previous_boot_virtual_target";}
  auto terminal=display_envelope::finish(lease,token);if(!terminal)return false;
  const auto correlated=nonce.empty()?new_token():nonce;
  if(!write_restored_receipt(token,correlated,lease,admission.identity)||!current(token))return false;
  if(terminal->has_value())write(terminal->value());else if(!fs::remove(file()))return false;
  log("previous boot session and verified physical layout reconciled");return true;
 }
};
struct reboot_serving_guard {
 handle mutex;bool locked=false;
 reboot_serving_guard(){
  DWORD session=0;if(!ProcessIdToSessionId(GetCurrentProcessId(),&session)||!support_root_and_session(session))return;
  const auto sid=process_sid(GetCurrentProcess());if(sid.empty())return;
  const auto name=L"Local\\LumaHostServing-"+std::wstring(sid.begin(),sid.end())+L"-"+std::to_wstring(session);
  mutex.reset(CreateMutexW(nullptr,FALSE,name.c_str()));if(!mutex.value)return;
  auto wait=WaitForSingleObject(mutex.value,0);locked=wait==WAIT_OBJECT_0||wait==WAIT_ABANDONED;
 }
 ~reboot_serving_guard(){if(locked)ReleaseMutex(mutex.value);}
};
inline reboot_result recover_reboot(const json&initial,const std::string&nonce){
 DWORD session=0;if(!ProcessIdToSessionId(GetCurrentProcessId(),&session)||!support_root_and_session(session))return reboot_result::not_applicable;
 if(!initial.contains("rebootRecovery")){
  const auto now=display_reboot::read_boot();const auto start=initial.at("start").get<std::uint64_t>(),caller=creation(GetCurrentProcess());
  // A legacy snapshot is safe for the old path only with positive same-boot
  // evidence. Missing history or a previous boot never authorizes raw-ID replay.
  return now.record&&now.time&&start>=now.time&&caller>=now.time?reboot_result::not_applicable:reboot_result::pending;
 }
 const auto&meta=initial.at("rebootRecovery");auto now=display_reboot::read_boot();
 display_reboot::boot before{meta.at("bootRecord").get<std::uint64_t>(),meta.at("bootTime").get<std::uint64_t>()};
 if(now.record==before.record&&now.time==before.time)return reboot_result::not_applicable;
 if(!display_reboot::prior_boot(before,now,initial.at("start").get<std::uint64_t>(),creation(GetCurrentProcess())))return reboot_result::pending;
 reboot_serving_guard serving;if(!serving.locked)return reboot_result::pending;
 const auto token=initial.at("token").get<std::string>();lease_gate operation(token);if(!operation.locked||!reboot_fenced(initial,now))return reboot_result::pending;
 luma::start_intent::journal_file journal(root()/L"config");std::string original;if(!journal.read(original))return reboot_result::pending;
 // Validate exact journal scope before doing display work. This computes bytes
 // only; its existing native file owner commits them after physical verification.
 if(!luma::start_intent::journal::reconcile_reboot(original,reboot_journal_scope(initial)))return reboot_result::pending;
 auto lease=initial;reboot_effects effects{lease,token,nonce,now,journal,original,{}, {}};
 return display_reboot::recover(effects)?reboot_result::completed:reboot_result::pending;
}

// Read-only startup projection: it only decides whether Test should continue
// its interrupted channel. Actual recovery later revalidates every fence.
inline int reboot_resume_probe(const std::string&nonce){
 if(!token_valid(nonce))return 2;bool interrupted=false;
 try {
  DWORD session=0;if(ProcessIdToSessionId(GetCurrentProcessId(),&session)&&support_root_and_session(session)&&owned_journal_location()&&fs::exists(file())) {
   auto lease=read();if(lease.contains("rebootRecovery")&&!lease.contains("physicalReturnDisposition")) {
    const auto&m=lease.at("rebootRecovery");const auto now=display_reboot::read_boot();
    if(display_reboot::prior_boot({m.at("bootRecord").get<std::uint64_t>(),m.at("bootTime").get<std::uint64_t>()},now,lease.at("start").get<std::uint64_t>(),creation(GetCurrentProcess()))&&old_owner_stopped(lease)&&no_native_writer()) {
     luma::start_intent::journal_file journal(root()/L"config");std::string bytes;
     interrupted=journal.read(bytes)&&luma::start_intent::journal::cold_streaming_matches(bytes,reboot_journal_scope(lease));
    }
   }
  }
 }catch(...){interrupted=false;}
 std::cout<<json{{"version",1},{"nonce",nonce},{"interruptedBoot",interrupted}}.dump()<<std::endl;return 0;
}
inline int recover_stale(){if(!fs::exists(file()))return 0;try{return guardian(read().at("token").get<std::string>(),true);}catch(...){return 2;}}
inline int recover_stale_v2(const std::string&nonce){if(!token_valid(nonce)||!fs::exists(file()))return 2;try{reboot_serving_guard serving;if(!serving.locked)return 4;return guardian(read().at("token").get<std::string>(),true,nonce);}catch(...){return 2;}}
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
