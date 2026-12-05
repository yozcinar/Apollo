#pragma once
#define LUMA_EXISTING_RESERVATION_TRANSFER 1
#define LUMA_EXISTING_CLEANUP_EXCLUSION 1
#define LUMA_CLEANUP_DEFERRED_EXCLUSION 1
#define LUMA_EXISTING_RESERVATION_PIN 1
#define LUMA_EXISTING_NO_COMMAND_POLICY 1
#define LUMA_EXISTING_SLOT_PREDICATE 1
#define LUMA_EXISTING_SCOPE_LOOKUP 1
#define LUMA_EXISTING_LAUNCH_PREFLIGHT 1
#define LUMA_EXISTING_RESUME_PREFLIGHT 1
#define LUMA_EXISTING_TCP_OWNER_PROOF 1
#define LUMA_EXISTING_HOST_PIN_BIND 1
#define LUMA_EXISTING_CHANNEL_PATH 1
#include "luma_start_journal.h"
#include <filesystem>
#include <type_traits>
namespace luma::start_intent {
struct scope {
  std::string operation, client, session, app, stream;
  bool empty() const { return operation.empty(); }
};
// OS TCP-table snapshot normalized to host byte order. Both reverse rows must
// be established, loopback-only and unique; no PID is accepted from a client.
struct tcp_owner_row {
  std::uint32_t local_addr, remote_addr;
  std::uint16_t local_port, remote_port;
  std::uint32_t pid;
  bool established;
};
inline std::optional<std::uint32_t> exact_loopback_owner(const std::vector<tcp_owner_row>& rows,
    std::uint16_t client_port, std::uint16_t server_port, std::uint32_t server_pid) {
  constexpr std::uint32_t loopback=0x7f000001;
  if(!client_port||!server_port||client_port==server_port||!server_pid)return {};
  std::uint32_t client_pid=0;unsigned clients=0,servers=0;
  for(const auto &row:rows) {
    if(!row.established||row.local_addr!=loopback||row.remote_addr!=loopback)continue;
    if(row.local_port==client_port&&row.remote_port==server_port){++clients;client_pid=row.pid;}
    if(row.local_port==server_port&&row.remote_port==client_port){++servers;if(row.pid!=server_pid)return {};}
  }
  if(clients!=1||servers!=1||!client_pid||client_pid==server_pid)return {};
  return client_pid;
}
// The birth value comes from the authenticated local Host process, never the
// Mac request. It is only a cross-check: PID ownership still comes from the OS
// tuple, and the returned handle must validate independently before and after a
// second complete TCP-table observation.
template<class Observe, class Open>
auto bind_loopback_lifetime(Observe observe, Open open, std::uint16_t client_port,
                            std::uint16_t server_port, std::uint32_t server_pid, std::uint64_t expected_birth)
  -> decltype(open(std::uint32_t{})) {
  try {
    if (!expected_birth) return {};
    auto first=observe();if(!first)return {};
    auto pid=exact_loopback_owner(*first,client_port,server_port,server_pid);if(!pid)return {};
    auto pinned=open(*pid);if(!pinned||pinned->created!=expected_birth||!pinned->valid())return {};
    auto second=observe();if(!second)return {};
    auto again=exact_loopback_owner(*second,client_port,server_port,server_pid);
    if(!again||*again!=*pid||!pinned->valid())return {};
    return pinned;
  }catch(...){return {};}
}
// The known folder is supplied by the OS, the native image by GetModuleFileName.
// The channel mapping mirrors SetupPaths/ManagedTestHost and HostChannelBridge.
template<class Same>
std::optional<std::filesystem::path> existing_channel_path(const std::filesystem::path &local,
    const std::filesystem::path &native_image,std::uint16_t web_port,Same same) {
  namespace fs=std::filesystem;
  if(!local.is_absolute()||!native_image.is_absolute())return {};
  fs::path native,host;
  // Stable web ports: legacy 47990 and the reserved bases 48989, 48889 and 48789 (+1). The native image
  // path still has to match the channel, so a wrong port cannot select another channel's Host.
  if(web_port==47990||web_port==48990||web_port==48890||web_port==48790){native=local/L"Luma"/L"PC"/L"Host"/L"sunshine.exe";host=local/L"Programs"/L"Luma Host"/L"Luma-Host.exe";}
  // Test web ports: 46990 (base 46989, below Windows' dynamic port range since 26 Nov 2026) and the
  // legacy 49990, which an install still on 49989 keeps for a start whose new ports were busy.
  else if(web_port==46990||web_port==49990){native=local/L"Luma"/L"RemoteTest"/L"PC"/L"Host"/L"sunshine.exe";host=local/L"Programs"/L"Luma Host Test"/L"Luma-Host-Test.exe";}
  else return {};
  if(!same(native.lexically_normal().wstring(),native_image.lexically_normal().wstring()))return {};
  return host.lexically_normal();
}
// The caller supplies bounded observations while holding the lifecycle mutex.
// Unknown child/group state must be passed as busy; no slot cleanup is implied.
// Only an exact positive observation can supply an existing-only target. A
// missing or ambiguous process is never permission to spawn or choose a PID.
template<class Games>
auto select_existing_identity(bool valid,std::uint64_t revision,std::uint64_t expected,
                              const Games &games,const std::string &uuid)
    -> std::optional<std::decay_t<decltype(games.front().processes.front())>> {
  using identity=std::decay_t<decltype(games.front().processes.front())>;
  const auto normalized=lower_uuid(uuid);
  if(!valid||revision!=expected||normalized.empty())return std::nullopt;
  std::optional<identity> selected;
  for(const auto &game:games)if(lower_uuid(game.uuid)==normalized) {
    if(selected||game.processes.size()!=1)return std::nullopt;
    selected=game.processes.front();
  }
  return selected;
}
inline bool existing_process_slot_clean(bool pin_valid, bool session_active, bool child_present,
                                        bool group_nonempty_or_unknown, bool old_launch, bool old_prep) {
  return pin_valid && !session_active && !child_present && !group_nonempty_or_unknown && !old_launch && !old_prep;
}
// Applies only to a private per-start copy. An existing-only attempt can
// never run configured app, prep, detached, state or client hook commands,
// including if its pinned process exits after admission.
template<class App, class Launch>
void restrict_existing_commands(bool existing_only, App &app, Launch &launch) {
  if (!existing_only) return;
  app.cmd.clear(); app.prep_cmds.clear(); app.detached.clear(); app.state_cmds.clear();
  launch.client_do_cmds.clear(); launch.client_undo_cmds.clear();
}
// GameStream's one existing query uuid, serialized as 32 lowercase hex bytes.
// Certificate UUID, rikeyid and native launch counter are separate identities.
inline std::string query_operation(const std::string &raw, std::size_t count) {
  if (count != 1 || raw.size() != 32 ||
      raw.find_first_not_of("0123456789abcdef") != std::string::npos)
    return {};
  return raw.substr(0, 8) + "-" + raw.substr(8, 4) + "-" + raw.substr(12, 4) + "-" +
         raw.substr(16, 4) + "-" + raw.substr(20);
}
enum class launch_mode { rejected, legacy, play, existing };
struct launch_decision { launch_mode mode = launch_mode::rejected; std::string error; };
// Called before proc::running(): that observation may reap a process or run undo
// commands. Existing-only and invalid scoped requests cannot enter it.
inline launch_decision launch_preflight(journal &j, const std::string &client, const std::string &raw_operation,
                                       std::size_t operation_count, const std::string &app_id,
                                       const std::string &app_uuid, bool special) {
  if (!j.required(client)) return j.has_active() ? launch_decision{launch_mode::rejected,"busy"} : launch_decision{launch_mode::legacy,{}};
  const auto operation=query_operation(raw_operation,operation_count);
  auto intent=j.intent(client,operation);
  if(operation.empty() || !intent || (intent->kind!="play" && intent->kind!="existing") ||
     intent->app_id!=app_id || special) return {launch_mode::rejected,"unsupported"};
  if(intent->kind=="existing") {
    if(!app_uuid.empty() && lower_uuid(app_uuid)!=intent->expected_app) return {launch_mode::rejected,"sessionChanged"};
    return {launch_mode::existing,{}};
  }
  return {launch_mode::play,{}};
}
inline launch_decision resume_preflight(journal &j, const std::string &client,
                                       const std::string &raw_operation, std::size_t operation_count) {
  if (!j.required(client)) return j.has_active() ? launch_decision{launch_mode::rejected,"busy"} : launch_decision{launch_mode::legacy,{}};
  const auto operation=query_operation(raw_operation,operation_count);
  auto intent=j.intent(client,operation);
  if(operation.empty() || !intent || (intent->kind!="play" && intent->kind!="resume"))
    return {launch_mode::rejected,"unsupported"};
  return {launch_mode::play,{}};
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
// Protected by scoped_cleanup_worker's mutex; queued and active work have the
// same pending lifetime. No disk, network, process or lifecycle work here.
class cleanup_exclusion {
  using key = std::pair<std::string, std::string>;
  std::map<key, scope> pending_;
  struct hold { scope old, next; bool deferred = false; };
  std::map<key, hold> held_;
  static key id(const scope &s) { return {s.client, s.operation}; }
  static bool complete(const scope &s) {
    return !s.operation.empty() && !s.client.empty() && !s.session.empty() && !s.app.empty() && !s.stream.empty();
  }
public:
  enum class enqueue_result { queued, already_pending, excluded, full };
  enqueue_result enqueue(const scope &owner) {
    if (!complete(owner)) return enqueue_result::excluded;
    if (auto held = held_.find(id(owner)); held != held_.end()) {
      if (same_scope(held->second.old, owner)) held->second.deferred = true;
      return enqueue_result::excluded;
    }
    const auto found = pending_.find(id(owner));
    if (found != pending_.end()) return same_scope(found->second, owner) ? enqueue_result::already_pending : enqueue_result::excluded;
    if (pending_.size() >= queue_limit) return enqueue_result::full;
    pending_.emplace(id(owner), owner); return enqueue_result::queued;
  }
  void finish(const scope &owner) {
    const auto found = pending_.find(id(owner));
    if (found != pending_.end() && same_scope(found->second, owner)) pending_.erase(found);
  }
  bool try_hold(const scope &old, const scope &next) {
    if (!complete(old) || !complete(next) || old.client != next.client || old.app != next.app ||
        old.operation == next.operation || pending_.count(id(old)) || held_.count(id(old)) || held_.size() >= queue_limit)
      return false;
    held_.emplace(id(old), hold{old, next, false}); return true;
  }
  bool release(const scope &old, const scope &next) {
    const auto found = held_.find(id(old));
    if (found == held_.end() || !same_scope(found->second.old, old) || !same_scope(found->second.next, next)) return false;
    const bool deferred = found->second.deferred; held_.erase(found); return deferred;
  }
};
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
// A Host-owned, pinned process supplies the bounded OS identity/liveness check.
// This interface is carried only by the existing start reservation.
struct existing_process_proof {
  virtual ~existing_process_proof() = default;
  virtual bool valid() const = 0;
};
// Caller holds the native lifecycle mutex. Withdrawal is sticky until an exact
// terminal release; a delayed HTTP worker cannot re-enter effects afterwards.
class effect_reservation {
  enum class phase { empty, reserved, entered, withdrawn };
  scope owner_;
  phase phase_ = phase::empty;
  bool existing_only_ = false;
  std::shared_ptr<existing_process_proof> existing_proof_; // Host-owned pin; released only with its exact scope.
  struct prior_reservation { scope owner; phase status; bool existing; std::shared_ptr<existing_process_proof> proof; };
  std::optional<prior_reservation> transfer_prior_;

public:
  bool reserve(const scope &owner, bool existing_only = false) {
    if (owner.empty() || phase_ != phase::empty) return false;
    owner_ = owner; phase_ = phase::reserved; existing_only_ = existing_only; existing_proof_.reset(); return true;
  }
  bool blocks_force() const { return existing_only_ && phase_ != phase::empty; }
  // Only after the journal confirms cancelled/none for this same operation:
  // a late cancellation must not release a claimed or foreign reservation.
  bool withdraw_existing_before_claim(const std::string &client,const std::string &operation) {
    if (transfer_prior_ || !existing_only_ || phase_ != phase::reserved || owner_.client != client || owner_.operation != operation) return false;
    owner_ = {}; phase_ = phase::empty; existing_only_ = false; existing_proof_.reset(); return true;
  }
  // Caller holds the lifecycle mutex and must have independently proved that
  // every old effect/cleanup/close worker is quiescent. This only performs
  // the exact ownership exchange; it cannot establish that proof itself.
  bool begin_existing_transfer(const scope &old,const scope &next) {
    if(transfer_prior_||phase_==phase::empty||!same_scope(owner_,old)||next.empty()||
       next.client.empty()||next.session.empty()||next.app.empty()||next.stream.empty()||
       next.operation==old.operation||next.client!=old.client||next.app!=old.app)return false;
    transfer_prior_=prior_reservation{owner_,phase_,existing_only_,existing_proof_};
    owner_=next;phase_=phase::reserved;existing_only_=true;existing_proof_.reset();return true;
  }
  std::optional<std::pair<scope,scope>> pending_existing_transfer(const std::string &client,const std::string &operation) const {
    if(!transfer_prior_||owner_.client!=client||owner_.operation!=operation)return std::nullopt;
    return std::make_pair(transfer_prior_->owner,owner_);
  }
  bool commit_existing_transfer(const scope &old,const scope &next) {
    if(!transfer_prior_||!same_scope(transfer_prior_->owner,old)||!same_scope(owner_,next))return false;
    transfer_prior_.reset();return true;
  }
  bool rollback_existing_transfer(const scope &old,const scope &next) {
    if(!transfer_prior_||!same_scope(transfer_prior_->owner,old)||!same_scope(owner_,next))return false;
    owner_=transfer_prior_->owner;phase_=transfer_prior_->status;existing_only_=transfer_prior_->existing;
    existing_proof_=transfer_prior_->proof;transfer_prior_.reset();return true;
  }
  bool transfer_after_verified_cleanup(const scope &old, const scope &next) {
    if (transfer_prior_ || phase_ == phase::empty || !same_scope(owner_, old) || next.empty() ||
        next.client.empty() || next.session.empty() || next.app.empty() || next.stream.empty() ||
        next.operation == old.operation || next.client != old.client || next.app != old.app)
      return false;
    owner_ = next; phase_ = phase::reserved; existing_only_ = true; existing_proof_.reset(); return true;
  }

  bool attach_existing_proof(const scope &owner, std::shared_ptr<existing_process_proof> proof) {
    if (!existing_only_ || phase_ != phase::reserved || !same_scope(owner_, owner) || !proof || existing_proof_) return false;
    existing_proof_ = std::move(proof); return true;
  }
  std::shared_ptr<existing_process_proof> existing_proof(const scope &owner) const {
    return existing_only_ && same_scope(owner_, owner) ? existing_proof_ : nullptr;
  }
  std::optional<scope> existing_scope(const std::string &client, const std::string &operation, const std::string &app) const {
    if (transfer_prior_ || !existing_only_ || phase_ != phase::reserved || !existing_proof_ ||
        owner_.client != client || owner_.operation != operation || owner_.app != app) return {};
    return owner_;
  }
  bool rebind_existing_stream(const scope &old, const scope &next) {
    if (transfer_prior_ || !existing_only_ || phase_ != phase::reserved || !existing_proof_ || !same_scope(owner_, old) ||
        old.operation != next.operation || old.client != next.client || old.session != next.session ||
        old.app != next.app || !positive_app(next.stream)) return false;
    owner_ = next; return true;
  }
  bool enter(const scope &owner) {
    if (transfer_prior_ || !same_scope(owner_, owner) || phase_ == phase::withdrawn) return false;
    if (phase_ != phase::reserved && phase_ != phase::entered) return false;
    phase_ = phase::entered; return true;
  }
  bool withdraw_before_effects(const scope &owner) {
    if (transfer_prior_ || !same_scope(owner_, owner) ||
        (phase_ != phase::reserved && phase_ != phase::withdrawn)) return false;
    phase_ = phase::withdrawn; return true;
  }
  // The scope that currently holds the slot, for diagnostics and the finished-row safety net. An exact existing
  // transfer in flight is reported as no holder: its reconcile step owns that slot.
  std::optional<scope> held() const { if (transfer_prior_ || phase_ == phase::empty || owner_.empty()) return std::nullopt; return owner_; }
  bool quiescent() const { return phase_ == phase::empty && owner_.empty(); }
  void release_terminal(const scope &owner) {
    if (!transfer_prior_ && same_scope(owner_, owner)) { owner_ = {}; phase_ = phase::empty; existing_only_ = false; existing_proof_.reset(); }
  }
};
} // namespace luma::start_intent
