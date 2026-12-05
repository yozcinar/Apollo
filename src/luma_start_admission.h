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
} // namespace luma::start_intent
