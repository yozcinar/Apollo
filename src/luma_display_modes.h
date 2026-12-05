#pragma once
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
#include <winsock2.h>
#include <windows.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <filesystem>
#include <fstream>
#include <set>
#include <tuple>
#include <nlohmann/json.hpp>
namespace luma::display_modes {
using json=nlohmann::json;
inline json memory=json::array();
inline std::string memory_stamp;
inline std::filesystem::path file(){wchar_t path[32768]{};GetModuleFileNameW(nullptr,path,32768);return std::filesystem::path(path).parent_path()/L"config"/L"advertised-display-modes.json";}
inline std::string driver_stamp(){
 // SudoVDA is a UMDF device (WUDFRd), not a Services/SudoVDA kernel
 // image. Bind observations to the present device's installed driver package.
 const GUID interface_id={0xe5bcc234,0x1e0c,0x418a,{0xa0,0xd4,0xef,0x8b,0x75,0x01,0x41,0x4d}};
 HDEVINFO devices=SetupDiGetClassDevsW(&interface_id,nullptr,nullptr,DIGCF_PRESENT|DIGCF_DEVICEINTERFACE);
 if(devices==INVALID_HANDLE_VALUE)return {};
 std::wstring inf,version,instance;unsigned count=0;
 for(DWORD index=0;;index++){
  SP_DEVINFO_DATA device{};device.cbSize=sizeof(device);
  if(!SetupDiEnumDeviceInfo(devices,index,&device))break;
  HKEY key=SetupDiOpenDevRegKey(devices,&device,DICS_FLAG_GLOBAL,0,DIREG_DRV,KEY_QUERY_VALUE);
  if(key==INVALID_HANDLE_VALUE)continue;
  auto value=[&](const wchar_t*name){wchar_t data[1024]{};DWORD size=sizeof(data);
   return RegGetValueW(key,nullptr,name,RRF_RT_REG_SZ,nullptr,data,&size)==ERROR_SUCCESS?std::wstring(data):std::wstring();};
  auto id=value(L"MatchingDeviceId"),next_inf=value(L"InfPath"),next_version=value(L"DriverVersion");
  RegCloseKey(key);
  wchar_t device_id[MAX_DEVICE_ID_LEN]{};
  if(_wcsicmp(id.c_str(),L"root\\sudomaker\\sudovda")||next_inf.empty()||next_version.empty()||
     !SetupDiGetDeviceInstanceIdW(devices,&device,device_id,MAX_DEVICE_ID_LEN,nullptr))continue;
  inf=next_inf;version=next_version;instance=device_id;++count;
 }
 SetupDiDestroyDeviceInfoList(devices);
 if(count!=1||std::filesystem::path(inf).filename()!=std::filesystem::path(inf))return {};
 wchar_t windows[MAX_PATH]{};if(!GetWindowsDirectoryW(windows,MAX_PATH))return {};
 try {
  auto path=std::filesystem::path(windows)/L"INF"/inf;
  auto identity=instance+L":"+inf+L":"+version;
  int size=WideCharToMultiByte(CP_UTF8,0,identity.c_str(),-1,nullptr,0,nullptr,nullptr);
  if(size<=1)return {};std::string stamp(size,'\0');
  WideCharToMultiByte(CP_UTF8,0,identity.c_str(),-1,stamp.data(),size,nullptr,nullptr);stamp.pop_back();
  return stamp+":"+std::to_string(std::filesystem::file_size(path))+":"+std::to_string(std::filesystem::last_write_time(path).time_since_epoch().count());
 }catch(...){return {};}
}
inline json families(){
 auto current_stamp=driver_stamp();
 if(current_stamp!=memory_stamp){memory=json::array();memory_stamp=current_stamp;}
 if(!memory.empty())return memory;
 try {auto path=file();if(!std::filesystem::exists(path)||std::filesystem::file_size(path)>128*1024)return memory;
  std::ifstream input(path);auto data=json::parse(input);auto stamp=driver_stamp();
  if(stamp.empty()||data.value("version",0)!=1||data.value("driver",std::string())!=stamp||!data.at("families").is_array()||data.at("families").size()>8)return memory;
  for(const auto&family:data.at("families")){if(family.at("width").get<int>()<320||family.at("width").get<int>()>16384||family.at("height").get<int>()<200||family.at("height").get<int>()>16384||family.at("fps").get<int>()<24||family.at("fps").get<int>()>360||!family.at("modes").is_array()||family.at("modes").size()>128)return memory;
   for(const auto&mode:family.at("modes"))if(!mode.is_array()||mode.size()!=3||mode[0].get<int>()<320||mode[0].get<int>()>16384||mode[1].get<int>()<200||mode[1].get<int>()>16384||mode[2].get<int>()<24||mode[2].get<int>()>360)return memory;
  }memory=data.at("families");
 }catch(...){}return memory;
}
inline json enumerate(const std::wstring&name){
 json modes=json::array();std::set<std::tuple<DWORD,DWORD,DWORD>> seen;
 DEVMODEW mode{};mode.dmSize=sizeof(mode);
 for(DWORD i=0;i<1024&&EnumDisplaySettingsW(name.c_str(),i,&mode);i++){
  if(mode.dmBitsPerPel!=32||mode.dmPelsWidth<320||mode.dmPelsHeight<200||mode.dmDisplayFrequency<24||mode.dmDisplayFrequency>360)continue;
  if(seen.emplace(mode.dmPelsWidth,mode.dmPelsHeight,mode.dmDisplayFrequency).second)modes.push_back({mode.dmPelsWidth,mode.dmPelsHeight,mode.dmDisplayFrequency});
  if(modes.size()>=128)break;
 }return modes;
}
inline bool contains(const json&modes,int width,int height,int fps){for(const auto&m:modes)if(m[0]==width&&m[1]==height&&m[2]==fps)return true;return false;}
inline void record(const std::wstring&name,int width,int height,int fps){
 auto modes=enumerate(name);if(modes.empty())return;
 auto next=families();for(auto it=next.begin();it!=next.end();)if(it->value("width",0)==width&&it->value("height",0)==height&&it->value("fps",0)==fps)it=next.erase(it);else ++it;
 next.push_back({{"width",width},{"height",height},{"fps",fps},{"modes",modes}});while(next.size()>8)next.erase(next.begin());memory=next;
 auto stamp=driver_stamp();if(stamp.empty())return;
 try {auto path=file(),tmp=path;tmp+=L".tmp";{std::ofstream output(tmp,std::ios::trunc);output<<json{{"version",1},{"driver",stamp},{"families",next}}.dump();output.flush();if(!output)return;}
  MoveFileExW(tmp.c_str(),path.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH);
 }catch(...){}
}
inline std::pair<int,int> base(int width,int height){
 std::pair<int,int> result{width,height};
 for(const auto&f:families())for(const auto&m:f.at("modes"))if(m[0]==width&&m[1]==height){
  int w=f.at("width"),h=f.at("height");if(w>=width&&h>=height&&w>result.first)result={w,h};
 }return result;
}
inline json snapshot(const std::wstring&active){
 json choices=json::array();std::set<std::tuple<int,int,int>> seen;
 auto known=families();
 for(auto it=known.rbegin();it!=known.rend();++it)for(const auto&m:it->at("modes")){auto key=std::make_tuple(m[0].get<int>(),m[1].get<int>(),m[2].get<int>());if(choices.size()<128&&seen.insert(key).second)choices.push_back(m);}
 auto current=active.empty()?json::array():enumerate(active);
 for(const auto&m:current){auto key=std::make_tuple(m[0].get<int>(),m[1].get<int>(),m[2].get<int>());if(choices.size()<128&&seen.insert(key).second)choices.push_back(m);}
 return {{"choices",choices},{"current",current}};
}
}
#endif
