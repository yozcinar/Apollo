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
  bool close_recovery_pending = false;
  unsigned long long relationship_generation = 0;
  std::string close_operation,closing_session,closing_owner,recovery_session,recovery_owner;
  bool suppress_reaping()const{return closing||close_recovery_pending;}
  bool can_reconcile_recovery(const luma::display_owner&owner)const{
    return close_recovery_pending&&!closing&&owner.session==recovery_session&&owner.client==recovery_owner&&
      (current.session.empty()||owner.session_matches(current.session,current.app,current.owner));
  }
  end_result begin_owned_end(const std::string&op,const std::string&session,const std::string&app,const std::string&owner){
    std::lock_guard lock(mutex);auto result=begin_end(session,app,owner);if(result==end_result::started)close_operation=op;return result;
  }
  void finish_owned_end(const std::string&op,const std::string&session,const std::string&owner){
    std::lock_guard lock(mutex);if(close_operation==op&&closing_session==session&&closing_owner==owner){closing=false;close_operation.clear();closing_session.clear();closing_owner.clear();}
  }
  void close_display_restored(const std::string&session,const std::string&owner){
    std::lock_guard lock(mutex);if(recovery_session==session&&recovery_owner==owner){close_recovery_pending=false;recovery_session.clear();recovery_owner.clear();}
  }
  bool begin_detached_force(const std::string&op,const std::string&session,const std::string&owner,unsigned long long generation){
    std::lock_guard lock(mutex);if(closing||preparing_display||(close_recovery_pending&&(recovery_session!=session||recovery_owner!=owner))||!current.session.empty()||!start_operation.empty()||generation!=relationship_generation||generation==~0ULL)return false;
    closing=true;close_operation=op;closing_session=session;closing_owner=owner;return true;
  }
  bool preparing_display = false;
  session_snapshot current;
  void opened(session_snapshot value) { std::lock_guard lock(mutex); if((current.session!=value.session||current.owner!=value.owner)&&relationship_generation!=~0ULL)++relationship_generation;current = std::move(value); }
  void cleared() { std::lock_guard lock(mutex); current = {}; }
  session_snapshot snapshot() { std::lock_guard lock(mutex); return current; }
  bool stream_admissible(const luma::display_owner&owner){
    std::lock_guard lock(mutex);
    if(closing||preparing_display||close_recovery_pending)return false;
    // Legacy input-only has no managed display owner. A retired owned handshake
    // always keeps its captured owner and can never become this empty case.
    return owner.empty()?current.session.empty():owner.session_matches(current.session,current.app,current.owner);
  }
  end_result begin_end(const std::string &session, const std::string &app, const std::string &owner) {
    std::lock_guard lock(mutex);
    if (closing || preparing_display || !start_operation.empty()) return end_result::busy;
    if (current.session.empty()) return end_result::inactive;
    if (owner.empty() || current.owner != owner) return end_result::wrong_owner;
    if (session.empty() || app.empty() || current.session != session || current.app != app) return end_result::changed;
    closing = true;close_operation.clear();closing_session=session;closing_owner=owner;close_recovery_pending=true;recovery_session=session;recovery_owner=owner;return end_result::started;
  }
  void finish_end() { std::lock_guard lock(mutex); closing = false;close_operation.clear();closing_session.clear();closing_owner.clear(); }
};
}
