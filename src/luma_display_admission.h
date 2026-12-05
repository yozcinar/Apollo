#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>
namespace luma::display_admission {
inline std::vector<unsigned char> identity(std::uint32_t volume,std::uint32_t high,std::uint32_t low,const std::vector<unsigned char>&sid){
 if(sid.empty()||sid.size()>68)throw std::invalid_argument("invalid SID length");
 constexpr char domain[]="LUMA-DISPLAY-ADMISSION-V1";
 std::vector<unsigned char> b(domain,domain+sizeof(domain));
 auto add=[&](std::uint32_t n){for(int i=0;i<4;i++)b.push_back(static_cast<unsigned char>((n>>(8*i))&255));};
 add(volume);add(high);add(low);add(static_cast<std::uint32_t>(sid.size()));b.insert(b.end(),sid.begin(),sid.end());return b;
}
template<class Hash> std::string name(std::uint32_t volume,std::uint32_t high,std::uint32_t low,const std::vector<unsigned char>&sid,Hash hash){
 constexpr char digits[]="0123456789ABCDEF";const auto digest=hash(identity(volume,high,low,sid));
 std::string out="Global\\Luma.DisplayAdmission.v1.";for(auto x:digest){out.push_back(digits[x>>4]);out.push_back(digits[x&15]);}return out;
}
}
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <bcrypt.h>
#include <filesystem>
#include <memory>
namespace luma::display_admission {
struct win_handle {HANDLE h=nullptr;~win_handle(){if(h&&h!=INVALID_HANDLE_VALUE)CloseHandle(h);}win_handle()=default;win_handle(const win_handle&)=delete;win_handle& operator=(const win_handle&)=delete;};
inline std::array<unsigned char,32> sha256(const std::vector<unsigned char>&data){
 BCRYPT_ALG_HANDLE alg=nullptr;BCRYPT_HASH_HANDLE hash=nullptr;std::array<unsigned char,32> result{};DWORD length=0,written=0;
 if(BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0)throw std::runtime_error("display gate hash unavailable");
 try {
  if(BCryptGetProperty(alg,BCRYPT_OBJECT_LENGTH,(PUCHAR)&length,sizeof(length),&written,0)<0||!length||length>65536)throw std::runtime_error("display gate hash size");
  std::vector<unsigned char> object(length);
  if(BCryptCreateHash(alg,&hash,object.data(),length,nullptr,0,0)<0 || BCryptHashData(hash,(PUCHAR)data.data(),(ULONG)data.size(),0)<0 || BCryptFinishHash(hash,result.data(),(ULONG)result.size(),0)<0)throw std::runtime_error("display gate hash failed");
  BCryptDestroyHash(hash);hash=nullptr;BCryptCloseAlgorithmProvider(alg,0);return result;
 }catch(...){if(hash)BCryptDestroyHash(hash);BCryptCloseAlgorithmProvider(alg,0);throw;}
}
inline void require_regular_root(const std::filesystem::path&root){
 for(auto path=root;!path.empty();){DWORD attrs=GetFileAttributesW(path.c_str());if(attrs==INVALID_FILE_ATTRIBUTES||(attrs&FILE_ATTRIBUTE_REPARSE_POINT))throw std::runtime_error("display root unavailable");auto next=path.parent_path();if(next==path)break;path=next;}
}
struct gate {
 win_handle directory,mutex;BY_HANDLE_FILE_INFORMATION identity{};bool locked=false;
 explicit gate(const std::filesystem::path&root){
  require_regular_root(root);
  directory.h=CreateFileW(root.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
  if(directory.h==INVALID_HANDLE_VALUE||!GetFileInformationByHandle(directory.h,&identity)||!(identity.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)||(identity.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))throw std::runtime_error("display root identity unavailable");
  require_regular_root(root);
  win_handle token;if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token.h))throw std::runtime_error("display gate token unavailable");
  DWORD size=0;GetTokenInformation(token.h,TokenUser,nullptr,0,&size);if(!size||size>65536)throw std::runtime_error("display gate SID unavailable");
  std::vector<unsigned char> buffer(size);if(!GetTokenInformation(token.h,TokenUser,buffer.data(),size,&size))throw std::runtime_error("display gate SID unavailable");
  auto sid=reinterpret_cast<TOKEN_USER*>(buffer.data())->User.Sid;if(!IsValidSid(sid))throw std::runtime_error("display gate SID invalid");
  DWORD sid_size=GetLengthSid(sid);auto sid_bytes=std::vector<unsigned char>((unsigned char*)sid,(unsigned char*)sid+sid_size);
  auto narrow=name(identity.dwVolumeSerialNumber,identity.nFileIndexHigh,identity.nFileIndexLow,sid_bytes,sha256);std::wstring mutex_name(narrow.begin(),narrow.end());
  LPWSTR sid_text=nullptr;if(!ConvertSidToStringSidW(sid,&sid_text))throw std::runtime_error("display gate SID unavailable");
  std::wstring sddl=L"O:"+std::wstring(sid_text)+L"D:P(A;;0x001f0001;;;"+sid_text+L")";LocalFree(sid_text);
  PSECURITY_DESCRIPTOR descriptor=nullptr;if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(),SDDL_REVISION_1,&descriptor,nullptr))throw std::runtime_error("display gate security unavailable");
  SECURITY_ATTRIBUTES attrs{sizeof(attrs),descriptor,FALSE};
  mutex.h=CreateMutexExW(&attrs,mutex_name.c_str(),0,SYNCHRONIZE|READ_CONTROL|MUTEX_MODIFY_STATE);LocalFree(descriptor);
  if(!mutex.h)throw std::runtime_error("display gate mutex unavailable");
  PSID owner=nullptr;PACL dacl=nullptr;PSECURITY_DESCRIPTOR actual=nullptr;
  if(GetSecurityInfo(mutex.h,SE_KERNEL_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,nullptr,&dacl,nullptr,&actual)!=ERROR_SUCCESS)throw std::runtime_error("display gate ACL unavailable");
  bool allowed=false;SECURITY_DESCRIPTOR_CONTROL control=0;DWORD revision=0;
  if(owner&&EqualSid(owner,sid)&&dacl&&dacl->AceCount==1&&GetSecurityDescriptorControl(actual,&control,&revision)&&(control&SE_DACL_PROTECTED)){
   void*raw=nullptr;if(GetAce(dacl,0,&raw)){auto ace=(ACCESS_ALLOWED_ACE*)raw;allowed=ace->Header.AceType==ACCESS_ALLOWED_ACE_TYPE && !(ace->Header.AceFlags&INHERITED_ACE) && ace->Mask==MUTEX_ALL_ACCESS && EqualSid(&ace->SidStart,sid);}
  }
  LocalFree(actual);if(!allowed)throw std::runtime_error("display gate ACL mismatch");
 }
 bool enter(DWORD timeout){
  auto state=WaitForSingleObject(mutex.h,timeout);if(state==WAIT_ABANDONED){if(!ReleaseMutex(mutex.h))throw std::runtime_error("display gate release failed");return false;}
  if(state!=WAIT_OBJECT_0)return false;
  locked=true;
  BY_HANDLE_FILE_INFORMATION now{};if(!GetFileInformationByHandle(directory.h,&now)||now.dwVolumeSerialNumber!=identity.dwVolumeSerialNumber||now.nFileIndexHigh!=identity.nFileIndexHigh||now.nFileIndexLow!=identity.nFileIndexLow||(now.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)){if(!ReleaseMutex(mutex.h))throw std::runtime_error("display gate release failed");locked=false;return false;}
  return true;
 }
 ~gate(){if(locked&&!ReleaseMutex(mutex.h))OutputDebugStringW(L"Luma display admission mutex release failed\n");}
};
}
#endif
