#pragma once
#include <mutex>
#include <string>
namespace luma {
struct session_snapshot { std::string session, app, app_id, name, owner; };
enum class end_result { started, inactive, changed, wrong_owner, busy };
class session_fence {
 public:
  std::recursive_mutex mutex;
  bool closing = false;
  bool preparing_display = false;
  unsigned long long display_epoch = 0;
  bool release_display = false;
  session_snapshot current;
  void opened(session_snapshot value) { std::lock_guard lock(mutex); ++display_epoch; release_display=false; current = std::move(value); }
  void cleared() { std::lock_guard lock(mutex); ++display_epoch; release_display=false; current = {}; }
  session_snapshot snapshot() { std::lock_guard lock(mutex); return current; }
  end_result begin_end(const std::string &session, const std::string &app, const std::string &owner) {
    std::lock_guard lock(mutex);
    if (closing || preparing_display) return end_result::busy;
    if (current.session.empty()) return end_result::inactive;
    if (owner.empty() || current.owner != owner) return end_result::wrong_owner;
    if (session.empty() || app.empty() || current.session != session || current.app != app) return end_result::changed;
    closing = true; return end_result::started;
  }
  void finish_end() { std::lock_guard lock(mutex); closing = false; }
};
}
