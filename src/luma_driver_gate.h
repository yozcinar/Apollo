#pragma once
#include <atomic>
#if defined(_WIN32)
#include <windows.h>
#endif
namespace luma::driver_gate {
inline std::atomic<bool> maintenance{false};
inline bool available(){
 if(maintenance.load())return false;
#if defined(_WIN32)
 HANDLE mutex=CreateMutexW(nullptr,FALSE,L"Global\\LumaSudoVDAInstall-v1");if(!mutex)return false;
 DWORD state=WaitForSingleObject(mutex,0);const bool okay=state==WAIT_OBJECT_0||state==WAIT_ABANDONED;
 if(okay)ReleaseMutex(mutex);CloseHandle(mutex);return okay;
#else
 return true;
#endif
}
}
