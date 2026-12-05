#pragma once
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
#include <windows.h>
#include <atomic>
#include <mutex>
#include <string>
#include <filesystem>
namespace luma::start_failure {
struct record {std::string id,code,owner;};
inline std::mutex mutex;inline record last;inline std::atomic<unsigned long long> sequence{0};
inline std::string& request_owner(){static thread_local std::string value;return value;}
inline std::string& request_code(){static thread_local std::string value;return value;}
inline void begin(const std::string& owner){request_owner()=owner;request_code().clear();}
inline bool reject(const std::string& code){
 wchar_t module[32768]{};GetModuleFileNameW(nullptr,module,32768);
 auto path=std::filesystem::path(module).parent_path()/L"config"/L"display-guardian.log";
 HANDLE output=CreateFileW(path.c_str(),FILE_APPEND_DATA,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr);
 if(output!=INVALID_HANDLE_VALUE){auto text=std::to_string(GetTickCount64())+" rejected code="+code+"\n";DWORD count=0;WriteFile(output,text.data(),(DWORD)text.size(),&count,nullptr);CloseHandle(output);}
 // Preserve the first cause; cleanup failure may follow it on the same request.
 if(request_code().empty()){
  request_code()=code;std::lock_guard lock(mutex);
  last={std::to_string(GetCurrentProcessId())+"-"+std::to_string(GetTickCount64())+"-"+std::to_string(++sequence),code,request_owner()};
 }
 return false;
}
inline record snapshot(){std::lock_guard lock(mutex);return last;}
}
#endif
