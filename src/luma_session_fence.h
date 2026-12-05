#pragma once
#include <mutex>
#include "luma_display_owner.h"
#include "luma_start_admission.h"
#include <string>
namespace luma {
struct session_snapshot { std::string session, app, app_id, name, owner; };
enum class end_result { started, inactive, changed, wrong_owner, busy };
class session_fence {
 public:
  std::recursive_mutex mutex;
  // Exact pending native start reservation, retained while journal I/O runs unlocked.
  std::string start_operation;
  start_intent::effect_reservation start_effects;
  bool closing = false;
  bool preparing_display = false;
  session_snapshot current;
  void opened(session_snapshot value) { std::lock_guard lock(mutex); current = std::move(value); }
  void cleared() { std::lock_guard lock(mutex); current = {}; }
  session_snapshot snapshot() { std::lock_guard lock(mutex); return current; }
  end_result begin_end(const std::string &session, const std::string &app, const std::string &owner) {
    std::lock_guard lock(mutex);
    if (closing || preparing_display || !start_operation.empty()) return end_result::busy;
    if (current.session.empty()) return end_result::inactive;
    if (owner.empty() || current.owner != owner) return end_result::wrong_owner;
    if (session.empty() || app.empty() || current.session != session || current.app != app) return end_result::changed;
    closing = true; return end_result::started;
  }
  void finish_end() { std::lock_guard lock(mutex); closing = false; }
};
}
