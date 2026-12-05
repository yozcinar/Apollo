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

#include <string_view>
namespace luma::guard_policy {
constexpr bool empty_desktop(std::string_view name,bool placeholder,bool command,bool process,bool group,bool detached) {
 return (name=="Desktop"||name=="Virtual Display")&&placeholder&&!command&&!process&&!group&&!detached;
}

struct grace_deadline {
 unsigned long long deadline;
 explicit grace_deadline(unsigned long long now):deadline(now+60000){}
 void connected(){deadline=0;}
 void disconnected(unsigned long long now){if(!deadline)deadline=now+60000;}
 bool expired(unsigned long long now)const{return deadline&&now>=deadline;}
 unsigned long remaining(unsigned long long now)const{return deadline?(now>=deadline?0:(unsigned long)(deadline-now)):0xffffffffUL;}
};
}
