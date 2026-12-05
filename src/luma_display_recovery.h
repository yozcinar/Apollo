#pragma once
#include <cstddef>
#include <cstdint>
#include "luma_display_guard_policy.h"
namespace luma::display_recovery {
// Bound both Win32 allocation sizes and arithmetic before making buffers.
constexpr bool bounded_path_counts(std::size_t paths,std::size_t modes,std::size_t path_size,std::size_t mode_size) {
 constexpr std::size_t max_bytes=131072;
 if(paths>512||modes>1024||path_size==0||mode_size==0)return false;
 if(paths>max_bytes/path_size)return false;
 const auto path_bytes=paths*path_size;
 return modes<=(max_bytes-path_bytes)/mode_size;
}
// This policy only gates an explicit owner-held disposition. It neither
// changes topology nor proves a DPI/target obligation restored.
struct acceptance_evidence {
 bool consent,lease,boot,user_session,native_idle,other_owner_idle,journal_clear,snapshot_stable,scope_current;
};
constexpr bool accept_current_layout(acceptance_evidence e) {
 return e.consent&&e.lease&&e.boot&&e.user_session&&e.native_idle&&e.other_owner_idle&&e.journal_clear&&e.snapshot_stable&&e.scope_current;
}
enum class target_presence { unknown, present, absent };
constexpr target_presence enumeration_presence(bool present,bool absence_allowed) {
 return present?target_presence::present:absence_allowed?target_presence::absent:target_presence::unknown;
}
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
