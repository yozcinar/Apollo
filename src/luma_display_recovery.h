#pragma once
#include "luma_display_guard_policy.h"
namespace luma::display_recovery {
enum class target_presence { unknown, present, absent };
enum class dpi_action { pending, restore_active, retire_absent };
enum class dpi_result { not_required, restored, retired_target_absent, pending };
constexpr dpi_action classify_target(bool active,bool safe,target_presence all){
 if(active)return safe?dpi_action::restore_active:dpi_action::pending;
 return all==target_presence::absent?dpi_action::retire_absent:dpi_action::pending;
}
struct result { dpi_result dpi=dpi_result::pending;bool physical_verified=false,complete=false; };
template<class Effects> result attempt(guard_policy::action decision,Effects&effects){
 result value;
 if((decision!=guard_policy::action::restore&&decision!=guard_policy::action::already_restored)||!effects.current())return value;
 value.dpi=effects.restore_dpi();
 if(!effects.current())return value;
 if(decision==guard_policy::action::restore&&!effects.restore_physical())return value;
 value.physical_verified=effects.physical_matches();
 if(!value.physical_verified||value.dpi==dpi_result::pending||!effects.current())return value;
 effects.remove_owned();
 value.physical_verified=effects.physical_matches();
 value.complete=value.physical_verified&&effects.current();
 return value;
}
}
