#pragma once
namespace luma::guard_policy {
enum class action { skip, wait, restore, already_restored };
struct evidence { bool matching_lease, owner_alive, normal_release, foreign_display, another_host_busy, owned_display_active, baseline_matches; };
constexpr action decide(evidence e) {
  if(!e.matching_lease)return action::skip;
  if(e.owner_alive&&!e.normal_release)return action::wait;
  if(e.foreign_display||e.another_host_busy)return action::wait;
  if(!e.owned_display_active&&e.baseline_matches)return action::already_restored;
  return action::restore;
}
}
