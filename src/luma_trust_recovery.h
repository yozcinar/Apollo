#pragma once
#include <filesystem>
#include <stdexcept>
#include <string>
#include <system_error>
#ifdef _WIN32
#include <windows.h>
#endif

namespace luma::trust_recovery {
// Only an address to the canonical managed owner. Native never writes this
// record or owns a parallel recovery journal/allow-list.
inline std::filesystem::path pending_from_module(const std::filesystem::path& module) {
  return module.parent_path().parent_path()/"Companion"/"relationships-recovery.dpapi";
}
inline std::filesystem::path utf8_path(const std::string& value) {
#ifdef __cpp_char8_t
  return std::filesystem::path(std::u8string(value.begin(),value.end()));
#else
  return std::filesystem::u8path(value);
#endif
}
inline bool blocked_path(const std::filesystem::path& path) {
  try {
    if(path.empty()||!path.is_absolute())return true;
    std::error_code error;
    if(!std::filesystem::is_directory(path.parent_path(),error)||error)return true;
    const bool pending=std::filesystem::exists(path,error);
    return pending||bool(error);
  } catch(...) {return true;}
}
inline bool blocked(const char* owner_path) {
  if(!owner_path)return true;
  try {return blocked_path(utf8_path(owner_path));}
  catch(...) {return true;}
}
template<class Clients,class Presented>
inline typename Clients::value_type current_client(const Clients& clients,const Presented& presented) {
  if(!presented)return {};
  for(const auto& current:clients)
    if(current&&current->uuid==presented->uuid&&current->cert==presented->cert)return current;
  return {};
}
inline bool owned_state_path(const std::filesystem::path& path,bool directory,bool missing_allowed=false) {
#ifdef _WIN32
  const auto attributes=GetFileAttributesW(path.c_str());
  if(attributes==INVALID_FILE_ATTRIBUTES) {
    const auto error=GetLastError();
    return missing_allowed&&error==ERROR_FILE_NOT_FOUND;
  }
  if(attributes&FILE_ATTRIBUTE_REPARSE_POINT)return false;
#endif
  std::error_code error;
  const auto status=std::filesystem::symlink_status(path,error);
  if(status.type()==std::filesystem::file_type::not_found)
    return missing_allowed&&(!error||error==std::errc::no_such_file_or_directory);
  if(error||std::filesystem::is_symlink(status))return false;
  return directory?std::filesystem::is_directory(status):std::filesystem::is_regular_file(status);
}
inline bool same_owned_state(const std::filesystem::path& configured,const std::filesystem::path& module) {
  const auto expected=module.parent_path()/"config"/"state.json";
  if(!configured.is_absolute()||!owned_state_path(module.parent_path(),true)||
     !owned_state_path(expected.parent_path(),true)||!owned_state_path(configured.parent_path(),true)||
     !owned_state_path(expected,false,true)||!owned_state_path(configured,false,true))return false;
  std::error_code error;
  if(std::filesystem::equivalent(configured,expected,error)&&!error)return true;
  error.clear();if(std::filesystem::exists(configured,error)||error)return false;
  error.clear();if(std::filesystem::exists(expected,error)||error)return false;
  if(configured.filename()!=expected.filename())return false;
  error.clear();return std::filesystem::equivalent(configured.parent_path(),expected.parent_path(),error)&&!error;
}
template<class Persist>
inline void checkpoint_empty(const std::filesystem::path& configured,const std::filesystem::path& module,bool empty,Persist persist) {
  if(!empty||!same_owned_state(configured,module))return;
  std::error_code error;
  if(std::filesystem::exists(configured,error)||error)return;
  error.clear();
  if(!std::filesystem::exists(pending_from_module(module),error)||error)return;
  // Persist through the existing native state owner; never reset games or
  // create a managed copy of native certificate authority.
  persist();
}
inline std::filesystem::path module_path() {
#ifdef _WIN32
  wchar_t name[32768]{};const auto count=GetModuleFileNameW(nullptr,name,32768);
  if(count&&count<32768)return std::filesystem::path(name);
#endif
  throw std::runtime_error("Private Host module path unavailable");
}
inline bool admission_blocked() {
  try {return blocked_path(pending_from_module(module_path()));}
  catch(...) {return true;}
}
inline bool owns_state(const std::string& configured) {
  try {return same_owned_state(utf8_path(configured),module_path());}
  catch(...) {return false;}
}
}
