#pragma once
#include "luma_start_journal.h"
namespace luma::start_intent {
struct scope {
  std::string operation, client, session, app, stream;
  bool empty() const { return operation.empty(); }
};
// GameStream's one existing query uuid, serialized as 32 lowercase hex bytes.
// Certificate UUID, rikeyid and native launch counter are separate identities.
inline std::string query_operation(const std::string &raw, std::size_t count) {
  if (count != 1 || raw.size() != 32 ||
      raw.find_first_not_of("0123456789abcdef") != std::string::npos)
    return {};
  return raw.substr(0, 8) + "-" + raw.substr(8, 4) + "-" + raw.substr(12, 4) + "-" +
         raw.substr(16, 4) + "-" + raw.substr(20);
}
inline bool legacy_effect(journal &journal, const std::string &client) {
  return !journal.required(client) && !journal.has_active();
}
inline bool owned_effect(journal &journal, const scope &owner) {
  return !owner.empty() &&
         journal.matches_scope(owner.client, owner.operation, owner.session, owner.app,
                               owner.stream) &&
         journal.effect_allowed(owner.client, owner.operation);
}
// Caller holds the slot mutex only for this bounded ownership transfer.
// The returned handles are joined outside it, by exactly one cleanup path.
template <class Container, class Predicate>
std::vector<typename Container::value_type> transfer_owned(Container &slots, Predicate owns) {
  std::vector<typename Container::value_type> result;
  for (auto it = slots.begin(); it != slots.end();) {
    if (owns(*it)) {
      result.push_back(*it);
      it = slots.erase(it);
    } else
      ++it;
  }
  return result;
}
inline bool same_scope(const scope &a, const scope &b) {
  return !a.empty() && a.operation == b.operation && a.client == b.client &&
         a.session == b.session && a.app == b.app && a.stream == b.stream;
}
// Used by the real native scheduler hook. Only one bounded set of futures is
// retained; polling never waits for durable I/O or runs a callback on the writer.
class expiry_sweep {
  struct item { request intent; std::shared_future<result> future; };
  std::vector<item> pending_;
public:
  std::size_t pending() const { return pending_.size(); }
  std::vector<request> tick(journal &journal,
      std::chrono::steady_clock::time_point now=std::chrono::steady_clock::now()) {
    std::vector<request> complete;
    for(auto it=pending_.begin();it!=pending_.end();) {
      if(it->future.wait_for(std::chrono::seconds(0))!=std::future_status::ready) { ++it;continue; }
      const auto value=it->future.get();
      if(value.cancellation_requested) complete.push_back(it->intent);
      it=pending_.erase(it);
    }
    // Failed/full admissions leave deadlines pending for the next tick; there
    // is no retry loop or task-per-operation allocation on the shared scheduler.
    if(pending_.empty())
      for(const auto &intent:journal.expired(now))
        pending_.push_back({intent,journal.cancel_async(intent.client,intent.operation,intent.expected,"expired")});
    return complete;
  }
};
// Caller holds the native lifecycle mutex. Withdrawal is sticky until an exact
// terminal release; a delayed HTTP worker cannot re-enter effects afterwards.
class effect_reservation {
  enum class phase { empty, reserved, entered, withdrawn };
  scope owner_;
  phase phase_ = phase::empty;
public:
  bool reserve(const scope &owner) {
    if (owner.empty() || phase_ != phase::empty) return false;
    owner_ = owner; phase_ = phase::reserved; return true;
  }
  bool enter(const scope &owner) {
    if (!same_scope(owner_, owner) || phase_ == phase::withdrawn) return false;
    if (phase_ != phase::reserved && phase_ != phase::entered) return false;
    phase_ = phase::entered; return true;
  }
  bool withdraw_before_effects(const scope &owner) {
    if (!same_scope(owner_, owner) ||
        (phase_ != phase::reserved && phase_ != phase::withdrawn)) return false;
    phase_ = phase::withdrawn; return true;
  }
  bool quiescent() const { return phase_ == phase::empty && owner_.empty(); }
  void release_terminal(const scope &owner) {
    if (same_scope(owner_, owner)) { owner_ = {}; phase_ = phase::empty; }
  }
};
} // namespace luma::start_intent
