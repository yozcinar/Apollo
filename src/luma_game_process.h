#pragma once
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
#include <winsock2.h>
#include <windows.h>
#include <tlhelp32.h>
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <regex>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>
namespace luma::game_process {
struct identity {DWORD pid=0;unsigned long long created=0;std::wstring executable;};
struct catalog_entry {std::vector<std::wstring> paths;bool legacy_lifecycle=false;bool steam=false;};
inline bool same_path(const std::wstring&a,const std::wstring&b){return CompareStringOrdinal(a.c_str(),-1,b.c_str(),-1,TRUE)==CSTR_EQUAL;}
inline unsigned long long creation(HANDLE p){FILETIME a{},b{},c{},d{};if(!GetProcessTimes(p,&a,&b,&c,&d))return 0;return ((unsigned long long)a.dwHighDateTime<<32)|a.dwLowDateTime;}
inline std::wstring image(HANDLE p){wchar_t path[32768]{};DWORD length=32768;return QueryFullProcessImageNameW(p,0,path,&length)?std::wstring(path,length):L"";}
inline catalog_entry catalog(const std::string& app,const std::string&command){
 catalog_entry result;
 try{
  std::smatch steam;static const std::regex pattern("steam://(?:rungameid|run)/([0-9]+)",std::regex::icase);
  if(!std::regex_search(command,steam,pattern))return result;result.steam=true;
  wchar_t module[32768]{};GetModuleFileNameW(nullptr,module,32768);
  auto file=std::filesystem::path(module).parent_path()/L"config"/L"game-executable-identities.json";
  if(!std::filesystem::exists(file)||std::filesystem::file_size(file)>1024*1024)return result;
  std::ifstream input(file);auto data=nlohmann::json::parse(input);
  if(data.value("version",0)!=1||!data.at("games").is_array()||data.at("games").size()>512)return result;
  for(const auto&row:data.at("games")){
   if(row.at("appUUID").get<std::string>()!=app||row.at("steamID").get<std::string>()!=steam[1].str())continue;
   const auto&paths=row.at("executables");if(!paths.is_array()||paths.size()>32)return {};
   for(const auto&item:paths){auto path=std::filesystem::u8path(item.get<std::string>());if(!path.is_absolute()||!std::filesystem::is_regular_file(path))continue;result.paths.push_back(std::filesystem::weakly_canonical(path).wstring());}
   result.legacy_lifecycle=row.value("legacyLifecycle",false);break;
  }
 }catch(...){result.paths.clear();}
 return result;
}
inline std::vector<identity> scan(const std::vector<std::wstring>&paths){
 std::vector<identity> found;if(paths.empty())return found;
 DWORD own_session=0;if(!ProcessIdToSessionId(GetCurrentProcessId(),&own_session))return found;
 HANDLE snapshot=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);if(snapshot==INVALID_HANDLE_VALUE)return found;
 PROCESSENTRY32W entry{};entry.dwSize=sizeof(entry);
 for(bool next=Process32FirstW(snapshot,&entry);next;next=Process32NextW(snapshot,&entry)){
  DWORD session=0;if(!ProcessIdToSessionId(entry.th32ProcessID,&session)||session!=own_session)continue;
  HANDLE process=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,entry.th32ProcessID);if(!process)continue;
  auto path=image(process);auto start=creation(process);CloseHandle(process);
  if(start&&std::any_of(paths.begin(),paths.end(),[&](const auto&p){return same_path(p,path);}))found.push_back({entry.th32ProcessID,start,path});
 }
 CloseHandle(snapshot);return found;
}
inline HANDLE checked(const identity&id,DWORD access){
 HANDLE process=OpenProcess(access|PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,id.pid);if(!process)return nullptr;
 if(creation(process)!=id.created||!same_path(image(process),id.executable)||WaitForSingleObject(process,0)!=WAIT_TIMEOUT){CloseHandle(process);return nullptr;}
 return process;
}
inline bool alive(const identity&id){auto process=checked(id,0);if(!process)return false;CloseHandle(process);return true;}
struct monitor_search {std::wstring name;HMONITOR monitor=nullptr;RECT work{};};
inline BOOL CALLBACK monitor_callback(HMONITOR m,HDC,LPRECT,LPARAM argument){auto&s=*(monitor_search*)argument;MONITORINFOEXW info{};info.cbSize=sizeof(info);if(GetMonitorInfoW(m,&info)&&same_path(info.szDevice,s.name)){s.monitor=m;s.work=info.rcWork;return FALSE;}return TRUE;}
struct windows {DWORD pid;std::vector<HWND> values;};
inline BOOL CALLBACK window_callback(HWND w,LPARAM argument){auto&list=*(windows*)argument;DWORD pid=0;GetWindowThreadProcessId(w,&pid);if(pid==list.pid&&IsWindowVisible(w)&&!GetWindow(w,GW_OWNER)&&!(GetWindowLongPtrW(w,GWL_EXSTYLE)&WS_EX_TOOLWINDOW))list.values.push_back(w);return TRUE;}
inline bool place(const std::vector<identity>&games,const std::wstring&display){
 monitor_search target{display};EnumDisplayMonitors(nullptr,nullptr,monitor_callback,(LPARAM)&target);if(!target.monitor)return false;
 bool any=false;
 for(const auto&game:games){
  if(!alive(game))continue;windows list{game.pid,{}};EnumWindows(window_callback,(LPARAM)&list);
  for(HWND window:list.values){
   RECT rect{};if(!GetWindowRect(window,&rect))continue;
   if(IsIconic(window))ShowWindowAsync(window,SW_RESTORE);
   if(MonitorFromWindow(window,MONITOR_DEFAULTTONULL)!=target.monitor){
    int width=std::min<LONG>(rect.right-rect.left,target.work.right-target.work.left),height=std::min<LONG>(rect.bottom-rect.top,target.work.bottom-target.work.top);
    if(!SetWindowPos(window,nullptr,target.work.left,target.work.top,width,height,SWP_NOACTIVATE|SWP_NOZORDER|SWP_ASYNCWINDOWPOS))return false;
   }
   bool verified=false;
   for(int attempt=0;attempt<10;attempt++){if(alive(game)&&MonitorFromWindow(window,MONITOR_DEFAULTTONULL)==target.monitor){verified=true;break;}Sleep(25);}
   if(!verified)return false;any=true;
  }
 }
 return any;
}
inline bool close(const std::vector<identity>&games,bool force){
 bool okay=true;
 for(const auto&game:games){
  auto process=checked(game,force?PROCESS_TERMINATE:0);if(!process)continue;
  if(force){if(!TerminateProcess(process,1))okay=false;}
  else {windows list{game.pid,{}};EnumWindows(window_callback,(LPARAM)&list);if(list.values.empty())okay=false;for(HWND window:list.values)if(!PostMessageW(window,WM_CLOSE,0,0))okay=false;}
  if(WaitForSingleObject(process,5000)!=WAIT_OBJECT_0)okay=false;CloseHandle(process);
 }
 return okay;
}
}
#endif
