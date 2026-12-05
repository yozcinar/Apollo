#pragma once
#define LUMA_DISPLAY_REBOOT_FLOW_V1 1
#define LUMA_LEGACY_BOOT_ADOPTION_V1 1
#define LUMA_REBOOT_READBACK_V1 1
#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <vector>
namespace luma::display_reboot {
struct boot {std::uint64_t record=0,time=0;};
// Trusted local boot event, process creation FILETIMEs. No wall-clock uptime estimate.
constexpr bool prior_boot(boot old,boot now,std::uint64_t owner_start,std::uint64_t caller_start) {
 return old.record&&old.time&&now.record&&now.time&&now.time>old.time&&
        (old.record!=now.record||old.time!=now.time)&&owner_start>=old.time&&
        owner_start<now.time&&caller_start>=now.time;
}
// Only a fresh local user decision may supersede a legacy physical intent.
struct legacy_evidence {boot now;std::uint64_t owner_start,caller_start;bool consent,lease_stable,snapshot_stable,native_idle,virtual_absent;};
constexpr bool legacy_allowed(legacy_evidence e){return e.now.record&&e.now.time&&e.owner_start&&e.owner_start<e.now.time&&e.caller_start>=e.now.time&&e.consent&&e.lease_stable&&e.snapshot_stable&&e.native_idle&&e.virtual_absent;}
// A resource can expire without its old physical arrangement being restored.
// The native admission caller holds its existing live journal/session fence.
struct resource_evidence {boot now;std::uint64_t owner_start,caller_start;bool scope,owner_stopped,lease_stable,snapshot_stable,virtual_absent,fenced;};
constexpr bool resource_expired(resource_evidence e){return e.now.record&&e.now.time&&e.owner_start&&e.owner_start<e.now.time&&e.caller_start>=e.now.time&&e.scope&&e.owner_stopped&&e.lease_stable&&e.snapshot_stable&&e.virtual_absent&&e.fenced;}
struct device {std::string adapter,monitor;std::uint64_t luid=0;std::uint32_t target=0,source=0;};
inline std::optional<std::vector<std::size_t>> match_devices(const std::vector<device>&saved,const std::vector<device>&now) {
 if(saved.empty()||saved.size()>16||now.size()!=saved.size())return {};
 std::set<std::pair<std::string,std::string>> old_keys,new_keys;
 for(const auto&d:saved)if(d.adapter.empty()||d.monitor.empty()||!old_keys.emplace(d.adapter,d.monitor).second)return {};
 for(const auto&d:now)if(d.adapter.empty()||d.monitor.empty()||!new_keys.emplace(d.adapter,d.monitor).second)return {};
 std::vector<std::size_t> mapping;
 for(const auto&d:saved){std::size_t i=0;for(;i<now.size();i++)if(d.adapter==now[i].adapter&&d.monitor==now[i].monitor)break;if(i==now.size())return {};mapping.push_back(i);}
 return mapping;
}
// Effects keep the existing exact lease and journal writer locks. Each platform
// effect revalidates ownership immediately before its first side effect.
template<class Effects> bool recover(Effects&e) {
 return e.fenced()&&e.prepare_physical()&&e.remove_virtual()&&e.restore_physical()&&
        e.verify_physical()&&e.settle_journal()&&e.commit_display();
}

}
