#pragma once
#if defined(_WIN32)
#include <windows.h>
#include <winevt.h>
#include <vector>
#include "luma_display_reboot.h"
namespace luma::display_reboot {
// Documented Windows Event Log API, local System channel only. No wall-clock
// subtraction, network request, event modification or new persistent store.
inline boot read_boot() {
 struct api {
  HMODULE module=LoadLibraryExW(L"wevtapi.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
  decltype(&EvtQuery) query=nullptr;decltype(&EvtNext) next=nullptr;
  decltype(&EvtCreateRenderContext) context=nullptr;decltype(&EvtRender) render=nullptr;decltype(&EvtClose) close=nullptr;
  api(){if(!module)return;query=reinterpret_cast<decltype(query)>(GetProcAddress(module,"EvtQuery"));next=reinterpret_cast<decltype(next)>(GetProcAddress(module,"EvtNext"));context=reinterpret_cast<decltype(context)>(GetProcAddress(module,"EvtCreateRenderContext"));render=reinterpret_cast<decltype(render)>(GetProcAddress(module,"EvtRender"));close=reinterpret_cast<decltype(close)>(GetProcAddress(module,"EvtClose"));}
  ~api(){if(module)FreeLibrary(module);}
 } a;
 if(!a.query||!a.next||!a.context||!a.render||!a.close)return {};
 struct event {EVT_HANDLE value;decltype(&EvtClose) close;~event(){if(value)close(value);}};
 event query{a.query(nullptr,L"System",L"*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=12]]",EvtQueryChannelPath|EvtQueryReverseDirection),a.close};
 if(!query.value)return {};
 EVT_HANDLE raw=nullptr;DWORD count=0;if(!a.next(query.value,1,&raw,1000,0,&count)||count!=1)return {};
 event item{raw,a.close},context{a.context(0,nullptr,EvtRenderContextSystem),a.close};if(!context.value)return {};
 DWORD needed=0,properties=0;a.render(context.value,item.value,EvtRenderEventValues,0,nullptr,&needed,&properties);
 if(GetLastError()!=ERROR_INSUFFICIENT_BUFFER||needed<sizeof(EVT_VARIANT)*EvtSystemPropertyIdEND||needed>16384)return {};
 // EVT_VARIANT storage gives the SDK's required alignment, unlike byte vectors.
 std::vector<EVT_VARIANT> values((needed+sizeof(EVT_VARIANT)-1)/sizeof(EVT_VARIANT));
 if(!a.render(context.value,item.value,EvtRenderEventValues,(DWORD)(values.size()*sizeof(EVT_VARIANT)),values.data(),&needed,&properties)||properties<=EvtSystemEventRecordId)return {};
 const auto&t=values[EvtSystemTimeCreated];const auto&r=values[EvtSystemEventRecordId];
 if(t.Type!=EvtVarTypeFileTime||r.Type!=EvtVarTypeUInt64)return {};
 return {r.UInt64Val,t.FileTimeVal};
}
}
#endif
