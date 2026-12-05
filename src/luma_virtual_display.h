#pragma once
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
#include "luma_display_guard.h"
#include "luma_virtual_display_policy.h"
namespace luma::virtual_display {
inline std::uint64_t adapter_key(LUID id){return (std::uint64_t)(std::uint32_t)id.HighPart<<32|id.LowPart;}
// Resolve precisely the target returned by our own AddVirtualDisplay call.
// Inactive remembered monitors are absent from SudoVDA's active-only lookup.
inline bool ready(const SUDOVDA::VIRTUAL_DISPLAY_ADD_OUT& owned,wchar_t* name){
 if(!display_guard::owns_current_lease())return false;
 UINT32 path_count=0,mode_count=0;
 if(GetDisplayConfigBufferSizes(QDC_ALL_PATHS,&path_count,&mode_count)||path_count>512||mode_count>1024)return false;
 std::vector<DISPLAYCONFIG_PATH_INFO> paths(path_count);std::vector<DISPLAYCONFIG_MODE_INFO> modes(mode_count);
 if(QueryDisplayConfig(QDC_ALL_PATHS,&path_count,paths.data(),&mode_count,modes.data(),nullptr))return false;
 paths.resize(path_count);modes.resize(mode_count);
 std::vector<virtual_display_policy::path> identities;
 for(const auto& path:paths)identities.push_back({adapter_key(path.targetInfo.adapterId),path.sourceInfo.id,path.targetInfo.id,(path.flags&DISPLAYCONFIG_PATH_ACTIVE)!=0,path.targetInfo.targetAvailable!=FALSE});
 auto selected=virtual_display_policy::select(identities,adapter_key(owned.AdapterLuid),owned.TargetId);
 if(!selected)return false;
 auto target=paths[*selected];
 if(!(target.flags&DISPLAYCONFIG_PATH_ACTIVE)){
  auto active=display_guard::query();
  target.flags|=DISPLAYCONFIG_PATH_ACTIVE;
  target.sourceInfo.modeInfoIdx=DISPLAYCONFIG_PATH_MODE_IDX_INVALID;
  target.targetInfo.modeInfoIdx=DISPLAYCONFIG_PATH_MODE_IDX_INVALID;
  active.paths.push_back(target);
  const auto flags=SDC_USE_SUPPLIED_DISPLAY_CONFIG|SDC_ALLOW_CHANGES;
  auto code=SetDisplayConfig((UINT32)active.paths.size(),active.paths.data(),(UINT32)active.modes.size(),active.modes.data(),flags|SDC_VALIDATE);
  if(!code&&display_guard::owns_current_lease()&&!display_guard::other_host_busy())code=SetDisplayConfig((UINT32)active.paths.size(),active.paths.data(),(UINT32)active.modes.size(),active.modes.data(),flags|SDC_APPLY);
  else if(!code)return false;
  display_guard::log("owned target activation code "+std::to_string(code));
  // Re-query on the next bounded iteration to obtain the active GDI name.
  return false;
 }
 DISPLAYCONFIG_SOURCE_DEVICE_NAME source{};
 source.header={DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME,sizeof(source),target.sourceInfo.adapterId,target.sourceInfo.id};
 if(DisplayConfigGetDeviceInfo(&source.header)||!source.viewGdiDeviceName[0])return false;
 wcscpy_s(name,CCHDEVICENAME,source.viewGdiDeviceName);return true;
}
}
#endif
