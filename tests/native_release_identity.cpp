#define LUMA_MANAGED_UI 1
#include <cassert>
#include <iostream>
#include "src/luma_game_process.h"
int main(int argc,char**argv){
 if(argc>1){Sleep((DWORD)std::stoul(argv[1]));return 0;}
 using namespace luma::game_process;
 identity own{GetCurrentProcessId(),creation(GetCurrentProcess()),image(GetCurrentProcess())};
 auto handle=checked(own,0);assert(handle);CloseHandle(handle);
 auto reused=own;++reused.created;assert(!checked(reused,0));
 auto renamed=own;renamed.executable+=L".different";assert(!checked(renamed,0));
 auto observed=observe({own.executable});assert(observed.valid);
 assert(std::any_of(observed.games.begin(),observed.games.end(),[&](const auto&p){return p.pid==own.pid&&p.created==own.created;}));
 auto child=[&](const wchar_t*milliseconds){wchar_t executable[32768]{};GetModuleFileNameW(nullptr,executable,32768);std::wstring command=L"\""+std::wstring(executable)+L"\" "+milliseconds;STARTUPINFOW start{};start.cb=sizeof(start);PROCESS_INFORMATION process{};assert(CreateProcessW(executable,command.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,nullptr,&start,&process));CloseHandle(process.hThread);return process.hProcess;};
 auto fast=child(L"30"),slow=child(L"300");
 assert(wait_for_exit({fast},1000)==exit_observation::stopped);
 assert(wait_for_exit({slow},1)==exit_observation::running);
 assert(wait_for_exit({slow},1000)==exit_observation::stopped);CloseHandle(fast);CloseHandle(slow);
 std::cout<<"PASS actual Windows process PID/creation/exe fence and read-only catalog observation; no processes closed\n";
}
