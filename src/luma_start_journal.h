#pragma once
#define LUMA_COMPLETED_START_RELEASE_V1 1
#define LUMA_REBOOT_JOURNAL_V1 1
#define LUMA_REBOOT_STREAM_PROBE_V1 1
#define LUMA_START_EXISTING_V1 1
#define LUMA_START_EXISTING_HANDOFF_V1 1
// Native-owned start admission. This is not a capability declaration: RTSP,
// preparation and exact resource recovery integration must precede activation.
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <future>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <vector>
namespace luma::start_intent {
inline constexpr std::size_t disk_limit = 256 * 1024, queue_limit = 32, terminal_limit = 16;
inline bool canonical_uuid(const std::string &s) {
  if (s.size() != 36)
    return false;
  for (std::size_t i = 0; i < s.size(); ++i) {
    if (i == 8 || i == 13 || i == 18 || i == 23) {
      if (s[i] != '-')
        return false;
    } else if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f')))
      return false;
  }
  return true;
}
// Existing native UUIDs are uppercase; only new wire UUIDs are required to
// be lowercase. Preserve native owner bytes internally and canonicalize on wire.
inline std::string lower_uuid(std::string value) {
  for (auto &c : value)
    if (c >= 'A' && c <= 'F')
      c = char(c - 'A' + 'a');
  return canonical_uuid(value) ? value : std::string{};
}
inline bool native_uuid(const std::string &value) { return !lower_uuid(value).empty(); }
inline bool positive_app(const std::string &s) {
  if (s.empty() || s.size() > 10 || s[0] == '0')
    return false;
  std::uint64_t n = 0;
  for (char c : s) {
    if (c < '0' || c > '9')
      return false;
    n = n * 10 + unsigned(c - '0');
  }
  return n <= 2147483647;
}
struct request {
  std::string client, operation;
  std::int32_t expected = 0;
  std::string kind, app_id, expected_session, expected_app;
  std::string stream_options {};
  std::string evidence_mode {}, observation_boot {}, observation_epoch {}, close_operation {};
  std::uint64_t observation_revision = 0;
};
struct result {
  std::string boot, operation, outcome = "unknown", state = "unknown", cleanup = "none",
                               error = "none", session, app, lease;
  std::int32_t start_revision = 0, operation_revision = 0, result_revision = 0;
  bool cancellation_requested = false, game_preserved = false;
};
class journal {
  using clock = std::chrono::steady_clock;
  struct entry {
    request intent;
    result value;
    std::string stream;
    bool tombstone = false, effects = false;
    bool created_current_runtime = false; // Memory-only evidence; decoded rows always start false.
    clock::time_point deadline{};
  };
  struct client_state {
    std::int32_t cursor = 0;
    bool required = false;
    std::vector<entry> records;
  };
  using table = std::map<std::string, client_state>;
  std::string boot_;
  std::function<bool(const std::string &)> persist_;
  mutable std::mutex state_mutex_;
  table published_;
  bool ready_ = false;
  std::atomic<bool> load_started_ {false};
  std::set<std::pair<std::string, std::string>> volatile_cancel_;
  // In-flight writer inputs, not a second durable journal or resource owner.
  std::map<std::pair<std::string, std::string>, std::int32_t> pending_existing_;
  std::set<std::pair<std::string, std::string>> pending_existing_cancel_;
  std::mutex queue_mutex_;
  std::condition_variable wake_;
  std::deque<std::function<void()>> queue_;
  bool stopping_ = false;
  std::size_t outstanding_ = 0;
  std::map<std::string, std::shared_future<result>> pending_cancel_;
  std::thread writer_;
  static bool unresolved(const entry &e) {
    return e.value.state == "accepted" || e.value.state == "executing" ||
           e.value.state == "awaitingStream" || e.value.state == "cancelling" ||
           e.value.cleanup == "pending" || e.value.cleanup == "failed" ||
           e.value.cleanup == "blocked";
  }
  static entry *find(client_state &c, const std::string &id) {
    for (auto &e : c.records)
      if (e.intent.operation == id)
        return &e;
    return nullptr;
  }
  result base(const std::string &op, std::int32_t cursor = 0) const {
    result r;
    r.boot = boot_;
    r.operation = op;
    r.start_revision = cursor;
    return r;
  }
  result rejected(const std::string &op, const std::string &code, std::int32_t cursor = 0) const {
    auto r = base(op, cursor);
    r.outcome = "rejected";
    r.error = code;
    return r;
  }
  static void put(std::string &out, std::uint32_t n) {
    for (int i = 3; i >= 0; --i)
      out.push_back(char(n >> (i * 8)));
  }
  static void put(std::string &out, const std::string &s) {
    put(out, std::uint32_t(s.size()));
    out += s;
  }
  static bool get(const std::string &in, std::size_t &p, std::uint32_t &n) {
    if (p > in.size() || in.size() - p < 4)
      return false;
    n = 0;
    for (int i = 0; i < 4; ++i)
      n = (n << 8) | static_cast<unsigned char>(in[p++]);
    return true;
  }
  static bool get(const std::string &in, std::size_t &p, std::string &s, std::size_t max = 64) {
    std::uint32_t n;
    if (!get(in, p, n) || n > max || p > in.size() || in.size() - p < n)
      return false;
    s = in.substr(p, n);
    p += n;
    return true;
  }
  static bool one_of(const std::string &s, std::initializer_list<const char *> choices) {
    for (auto c : choices)
      if (s == c)
        return true;
    return false;
  }
  static bool valid_existing_fields(const request &q, bool tombstone = false) {
    const bool empty = q.evidence_mode.empty() && q.observation_boot.empty() &&
      q.observation_epoch.empty() && q.close_operation.empty() && q.observation_revision == 0;
    if (tombstone || q.kind != "existing") return empty;
    if (!canonical_uuid(q.expected_app) || !canonical_uuid(q.observation_boot) ||
        !canonical_uuid(q.observation_epoch)) return false;
    if (q.evidence_mode == "freshObservation")
      return q.expected_session.empty() && q.close_operation.empty();
    if (q.evidence_mode == "closeBound")
      return canonical_uuid(q.expected_session) && canonical_uuid(q.close_operation);
    return false;
  }
  static std::string encode(const table &rows) {
    bool v3 = false;
    for (const auto &client : rows) for (const auto &e : client.second.records)
      if (e.intent.kind == "existing") v3 = true;
    std::string out = v3 ? "LUMA-START-3\n" : "LUMA-START-2\n";
    put(out, std::uint32_t(rows.size()));
    for (const auto &pair : rows) {
      put(out, pair.first);
      const auto &c = pair.second;
      put(out, std::uint32_t(c.cursor));
      put(out, c.required ? 1u : 0u);
      put(out, std::uint32_t(c.records.size()));
      for (const auto &e : c.records) {
        const auto &r = e.value;
        put(out, e.intent.operation);
        put(out, std::uint32_t(e.intent.expected));
        put(out, e.intent.kind);
        put(out, e.intent.app_id);
        put(out, e.intent.expected_session);
        put(out, e.intent.expected_app);
        put(out, e.intent.stream_options);
        if (v3) {
          put(out, e.intent.evidence_mode); put(out, e.intent.observation_boot);
          put(out, e.intent.observation_epoch); put(out, e.intent.close_operation);
          put(out, std::uint32_t(e.intent.observation_revision >> 32));
          put(out, std::uint32_t(e.intent.observation_revision));
        }
        put(out, e.stream);
        put(out, r.session);
        put(out, r.app);
        put(out, r.lease);
        put(out, r.state);
        put(out, r.cleanup);
        put(out, r.error);
        put(out, std::uint32_t(r.operation_revision));
        put(out, std::uint32_t(r.result_revision));
        put(out, (e.tombstone ? 1u : 0u) | (e.effects ? 2u : 0u) |
                     (r.cancellation_requested ? 4u : 0u) | (r.game_preserved ? 8u : 0u));
      }
    }
    return out;
  }
  static bool decode(const std::string &in, table &rows) {
    const std::string magic = "LUMA-START-1\n";
    const bool v3=in.compare(0,magic.size(),"LUMA-START-3\n")==0;
    const bool v2=v3 || in.compare(0,magic.size(),"LUMA-START-2\n")==0;
    if (in.size() > disk_limit || (!v2&&in.compare(0, magic.size(), magic) != 0))
      return false;
    std::size_t p = magic.size();
    std::uint32_t count;
    if (!get(in, p, count) || count > 256)
      return false;
    for (std::uint32_t i = 0; i < count; ++i) {
      std::string id;
      std::uint32_t cursor, required, n;
      if (!get(in, p, id) || !native_uuid(id) || rows.count(id) || !get(in, p, cursor) ||
          cursor > 2147483647 || !get(in, p, required) || required != 1 || !get(in, p, n) ||
          n > terminal_limit + 1)
        return false;
      client_state c;
      c.cursor = std::int32_t(cursor);
      c.required = true;
      std::set<std::string> ids;
      int pending = 0;
      for (std::uint32_t k = 0; k < n; ++k) {
        entry e;
        auto &r = e.value;
        std::uint32_t expected, rev, change, flags, revision_hi=0, revision_lo=0;
        e.intent.client = id;
        if (!get(in, p, e.intent.operation) || !canonical_uuid(e.intent.operation) ||
            !ids.insert(e.intent.operation).second || !get(in, p, expected) ||
            expected >= 2147483647 || !get(in, p, e.intent.kind) || !get(in, p, e.intent.app_id) ||
            !get(in, p, e.intent.expected_session) || !get(in, p, e.intent.expected_app) ||
            (v2&&!get(in,p,e.intent.stream_options,2048)) ||
            (v3&&(!get(in,p,e.intent.evidence_mode) || !get(in,p,e.intent.observation_boot) ||
                  !get(in,p,e.intent.observation_epoch) || !get(in,p,e.intent.close_operation) ||
                  !get(in,p,revision_hi) || !get(in,p,revision_lo))) ||
            !get(in, p, e.stream) || !get(in, p, r.session) || !get(in, p, r.app) ||
            !get(in, p, r.lease) || !get(in, p, r.state) || !get(in, p, r.cleanup) ||
            !get(in, p, r.error) || !get(in, p, rev) || rev == 0 || rev > cursor ||
            !get(in, p, change) || change == 0 || change > 2147483647 || !get(in, p, flags) ||
            flags > 15)
          return false;
        e.intent.expected = std::int32_t(expected);
        e.intent.observation_revision = (std::uint64_t(revision_hi) << 32) | revision_lo;
        r.operation = e.intent.operation;
        r.operation_revision = std::int32_t(rev);
        r.result_revision = std::int32_t(change);
        e.tombstone = flags & 1;
        e.effects = flags & 2;
        r.cancellation_requested = flags & 4;
        r.game_preserved = flags & 8;
        if (!one_of(r.state, {"accepted", "executing", "awaitingStream", "streaming", "cancelling",
                              "cancelled", "failed"}) ||
            !one_of(r.cleanup, {"none", "pending", "verified", "failed", "blocked"}) ||
            !one_of(r.error,
                    {"none", "cancelled", "expired", "preparationFailed", "gameLaunchFailed",
                     "encoderUnavailable", "displayRestorePending", "displayRestoreFailed",
                     "recoveryPending", "privacyApprovalRequired", "unknown"}))
          return false;
        if ((!r.session.empty() || !r.app.empty()) &&
            (!native_uuid(r.session) || !native_uuid(r.app)))
          return false;
        if (!r.lease.empty() &&
            (r.session.empty() || r.lease.size() != 32 ||
             r.lease.find_first_not_of("0123456789abcdef") != std::string::npos))
          return false;
        if (!e.stream.empty() && !positive_app(e.stream))
          return false;
        if (!e.tombstone &&
            (!one_of(e.intent.kind, {"play", "resume", "existing"}) || !positive_app(e.intent.app_id)))
          return false;
        if (!e.tombstone && e.intent.kind == "play" &&
            (!e.intent.expected_session.empty() || !e.intent.expected_app.empty()))
          return false;
        if (!e.tombstone && e.intent.kind == "resume" &&
            (!canonical_uuid(e.intent.expected_session) || !canonical_uuid(e.intent.expected_app)))
          return false;
        if (!valid_existing_fields(e.intent, e.tombstone)) return false;
        if (unresolved(e) && ++pending > 1)
          return false;
        c.records.push_back(std::move(e));
      }
      rows.emplace(id, std::move(c));
    }
    return p == in.size();
  }
  result current(const entry &e, std::int32_t cursor, const char *outcome = "noChange") const {
    auto r = e.value;
    r.boot = boot_;
    r.start_revision = cursor;
    r.outcome = outcome;
    return r;
  }
  // The writer owns mutations; state_mutex_ is held only for bounded memory copies.
  // Persistence runs without state/lifecycle locks. Queries never wait for it.
  result commit(table next, const std::string &client, const std::string &operation) {
    auto bytes = encode(next);
    if (bytes.size() > disk_limit)
      return rejected(operation, "limit");
    bool stored = false;
    try {
      stored = persist_(bytes);
    } catch (...) {
      stored = false;
    }
    if (!stored)
      return rejected(operation, "ioFailure");
    auto &c = next.at(client);
    auto r = current(*find(c, operation), c.cursor, "accepted");
    {
      std::lock_guard lock(state_mutex_);
      published_ = std::move(next);
      if (volatile_cancel_.count({client, operation}) && !r.cancellation_requested) {
        r.cancellation_requested = true;
        r.state = "cancelling";
        r.cleanup = "pending";
        r.outcome = "unknown";
        r.error = "cancelled";
      } else if (r.cancellation_requested)
        volatile_cancel_.erase({client, operation});
    }
    return r;
  }
  static std::shared_future<result> ready_result(result value) {
    std::promise<result> promise;
    promise.set_value(std::move(value));
    return promise.get_future().share();
  }
  template <class F>
  std::shared_future<result> enqueue_mutation(const std::string &client, const std::string &op, F fn,
                const std::string &coalesce = {}) {
    std::shared_future<result> future;
    {
      std::lock_guard lock(queue_mutex_);
      auto prior = pending_cancel_.find(coalesce);
      if (!coalesce.empty() && prior != pending_cancel_.end())
        future = prior->second;
      else {
        if (stopping_ || outstanding_ >= queue_limit)
          return ready_result(rejected(op, "limit"));
        const auto admission_deadline = clock::now() + std::chrono::seconds(5);
        auto task = std::make_shared<std::packaged_task<result()>>(
            [this, client, op, fn, admission_deadline] {
              if (clock::now() >= admission_deadline) {
                auto r = base(op);
                r.error = "unknown";
                return r;
              }
              table next;
              {
                std::lock_guard state(state_mutex_);
                if (!ready_)
                  return rejected(op, "ioFailure");
                next = published_;
              }
              return fn(next);
            });
        future = task->get_future().share();
        ++outstanding_;
        if (!coalesce.empty())
          pending_cancel_[coalesce] = future;
        queue_.push_back([this, task, coalesce] {
          (*task)();
          std::lock_guard q(queue_mutex_);
          --outstanding_;
          if (!coalesce.empty())
            pending_cancel_.erase(coalesce);
        });
        wake_.notify_one();
      }
    }
    return future;
  }
  template <class F>
  result mutate(const std::string &client, const std::string &op, F fn,
                const std::string &coalesce = {}) {
    auto future = enqueue_mutation(client, op, std::move(fn), coalesce);
    if (future.wait_for(std::chrono::seconds(5)) != std::future_status::ready) {
      auto r = base(op);
      r.error = "unknown";
      return r;
    }
    return future.get();
  }
  static void trim(client_state &c) {
    const auto limit =
        terminal_limit + std::size_t(std::any_of(c.records.begin(), c.records.end(), unresolved));
    while (c.records.size() > limit) {
      auto i = std::find_if(c.records.begin(), c.records.end(),
                            [](const auto &e) { return !unresolved(e); });
      if (i == c.records.end())
        break;
      c.records.erase(i);
    }
  }

public:
  // Captured by the existing native start owner, never supplied by a peer.
  struct release_binding {
    std::string client,operation,session,app,stream,lease;
    std::int32_t operation_revision=0,result_revision=0;
  };
  struct release_completion {
    release_binding binding;
    bool completed=false,game_preserved=false,exclusive_writer=false,admission_closed=false,runtime_quiescent=false;
  };
  struct release_capture {bool known=false;std::optional<release_binding> binding;};
  static bool same_release_identity(const release_binding&a,const release_binding&b){return
    a.client==b.client&&a.operation==b.operation&&a.session==b.session&&a.app==b.app&&a.stream==b.stream&&a.lease==b.lease&&a.operation_revision==b.operation_revision&&a.result_revision==b.result_revision;}
  static bool valid_release_binding(const release_binding&b) {
    return native_uuid(b.client)&&canonical_uuid(b.operation)&&native_uuid(b.session)&&native_uuid(b.app)&&
      !b.stream.empty()&&b.stream.size()<=64&&b.lease.size()==32&&b.lease.find_first_not_of("0123456789abcdef")==std::string::npos&&
      b.operation_revision>0&&b.result_revision>0&&b.result_revision<2147483647;
  }
private:
  static entry* release_candidate(table&rows,const release_binding&b,bool current_runtime) {
    if(!valid_release_binding(b))return nullptr;
    entry* found=nullptr;std::size_t active=0;
    for(auto&client:rows)for(auto&e:client.second.records) {
      if(!unresolved(e)&&e.value.state!="streaming")continue;
      ++active;
      if(client.first!=b.client||e.intent.operation!=b.operation)continue;
      if(e.tombstone||!e.effects||(current_runtime&&!e.created_current_runtime)||
         e.value.operation_revision!=b.operation_revision||client.second.cursor!=b.operation_revision||
         e.intent.expected!=b.operation_revision-1||e.value.result_revision!=b.result_revision||
         e.value.session!=b.session||e.value.app!=b.app||e.stream!=b.stream||e.value.lease!=b.lease||
         (e.value.state!="streaming"&&!(e.value.state=="cancelling"&&e.value.cancellation_requested&&e.value.cleanup=="blocked"&&e.value.error=="recoveryPending")))return nullptr;
      found=&e;
    }
    return active==1?found:nullptr;
  }
  static void apply_release(entry&e,bool preserved) {
    e.value.state="cancelled";e.value.cleanup="verified";e.value.error="none";
    e.value.cancellation_requested=true;e.value.game_preserved=preserved;++e.value.result_revision;
  }
public:
  release_capture capture_release(const std::string&client,const std::string&session,const std::string&app,
                                  const std::string&stream,const std::string&lease) const {
    std::lock_guard lock(state_mutex_);if(!ready_)return {};
    auto ci=published_.find(client);
    if(ci==published_.end()||!ci->second.required)return {true,{}}; // known legacy non-participant
    for(const auto&e:ci->second.records)if(e.effects&&e.value.session==session&&e.value.app==app&&e.stream==stream&&e.value.lease==lease&&
        e.value.state=="cancelled"&&e.value.cleanup=="verified")return {true,{}}; // already-retired paused session may still be closed
    for(const auto&e:ci->second.records)if(e.created_current_runtime&&e.effects&&e.value.state=="streaming"&&
        e.value.session==session&&e.value.app==app&&e.stream==stream&&e.value.lease==lease&&e.value.operation_revision==ci->second.cursor) {
      release_binding b{client,e.intent.operation,session,app,stream,lease,e.value.operation_revision,e.value.result_revision};
      if(valid_release_binding(b))return {true,b};
    }
    return {};
  }
  // Existing queued writer owns the only mutation. The returned pin holds exact
  // receipt/lease/root exclusion through persist+publish, never through waiting.
  result complete_release(release_binding b,bool preserved,std::function<std::shared_ptr<void>()> pin) {
    return mutate(b.client,b.operation,[this,b,preserved,pin=std::move(pin)](table&next){
      auto candidate=release_candidate(next,b,true);
      if(!candidate)return rejected(b.operation,"operationChanged");
      auto held=pin?pin():std::shared_ptr<void>{};if(!held)return rejected(b.operation,"recoveryPending");
      apply_release(*candidate,preserved);return commit(std::move(next),b.client,b.operation);
    });
  }
  static std::optional<std::string> reconcile_completed_release(const std::string&bytes,const release_completion&proof) {
    if(!proof.completed||!proof.exclusive_writer||!proof.admission_closed||!proof.runtime_quiescent)return {};
    table rows;if(bytes.empty()||!decode(bytes,rows))return {};
    auto candidate=release_candidate(rows,proof.binding,false);if(!candidate)return {};
    apply_release(*candidate,proof.game_preserved);return encode(rows);
  }
  enum class cold_observation { empty, terminal, blocked, unknown };
  // Decode only; unlike load(), this never normalizes or persists a journal.
  // Callers must hold the existing exclusive journal-file lock until consumption.
  static cold_observation inspect_cold(const std::string &bytes) {
    if (bytes.empty()) return cold_observation::empty;
    table rows;
    if (!decode(bytes, rows)) return cold_observation::unknown;
    bool any = false;
    for (const auto &client : rows)
      for (const auto &entry : client.second.records) {
        any = true;
        if (unresolved(entry) || entry.value.state == "streaming") return cold_observation::blocked;
      }
    return any ? cold_observation::terminal : cold_observation::empty;
  }
  // Called only by the existing cold native file owner, with its exclusive
  // writer lock and unpublished admission held through atomic file replacement.
  // Display proof belongs to the same exact lease; another client's unresolved
  // row makes the entire operation fail, rather than broadening cleanup.
  struct reboot_scope {
    std::string client,session,app,stream,lease;
    bool prior_boot=false,exclusive_writer=false,runtime_quiescent=false,display_verified=false;
  };
  static std::optional<std::string> reconcile_reboot(const std::string&bytes,const reboot_scope&scope) {
    if(!scope.prior_boot||!scope.exclusive_writer||!scope.runtime_quiescent||!scope.display_verified||
       !native_uuid(scope.client)||!native_uuid(scope.session)||!native_uuid(scope.app)||!positive_app(scope.stream)||
       scope.lease.size()!=32||scope.lease.find_first_not_of("0123456789abcdef")!=std::string::npos)return {};
    table rows;if(!bytes.empty()&&!decode(bytes,rows))return {};
    entry* candidate=nullptr;
    for(auto&client:rows)for(auto&e:client.second.records) {
      if(!unresolved(e)&&e.value.state!="streaming")continue;
      if(candidate||lower_uuid(client.first)!=lower_uuid(scope.client)||!e.effects||e.tombstone||
         e.value.operation_revision!=client.second.cursor||e.intent.expected!=client.second.cursor-1||
         lower_uuid(e.value.session)!=lower_uuid(scope.session)||lower_uuid(e.value.app)!=lower_uuid(scope.app)||
         e.stream!=scope.stream||(!e.value.lease.empty()&&e.value.lease!=scope.lease)||
         (e.value.state!="streaming"&&!(e.value.state=="cancelling"&&e.value.cancellation_requested&&e.value.cleanup=="blocked"&&e.value.error=="recoveryPending")))return {};
      candidate=&e;
    }
    if(!candidate)return bytes; // exact prior commit, or no journal obligation.
    auto&r=candidate->value;if(r.result_revision==2147483647)return {};
    r.state="cancelled";r.cleanup="verified";r.error="none";r.cancellation_requested=true;r.game_preserved=false;
    ++r.result_revision;
    return encode(rows);
  }
  // A projection for startup channel intent only, never cleanup permission.
  static bool cold_streaming_matches(const std::string&bytes,const reboot_scope&scope) {
    if(!reconcile_reboot(bytes,scope))return false;
    table rows;if(bytes.empty()||!decode(bytes,rows))return false;
    for(const auto&client:rows)for(const auto&e:client.second.records)if(e.value.state=="streaming")return true;
    return false;
  }
  journal(std::string boot, std::function<bool(const std::string &)> persist)
      : boot_(lower_uuid(std::move(boot))), persist_(std::move(persist)), writer_([this] {
          for (;;) {
            std::function<void()> job;
            {
              std::unique_lock lock(queue_mutex_);
              wake_.wait(lock, [&] { return stopping_ || !queue_.empty(); });
              if (stopping_ && queue_.empty())
                return;
              job = std::move(queue_.front());
              queue_.pop_front();
            }
            job();
          }
        }) {}
  ~journal() {
    {
      std::lock_guard lock(queue_mutex_);
      stopping_ = true;
    }
    wake_.notify_one();
    writer_.join();
  }
  journal(const journal &) = delete;
  journal &operator=(const journal &) = delete;
  // Called once before exposing endpoints/admission. Missing file is represented
  // by an empty input only by the file adapter after distinguishing I/O errors.
  struct startup_recovery {
    bool exclusive_writer = false, admission_closed = false, runtime_quiescent = false;
    std::optional<release_completion> completed_release{};
    std::shared_ptr<void> completed_pin{};
  };
  bool load(const std::string &bytes) { return load(bytes, {}); }
  // Only the first, unpublished startup load may retire an interrupted intent
  // that never crossed claim(). The native caller attests exclusive file
  // ownership and no lifecycle/RTSP/display work before exposing admission.
  // This is not finish_no_effects: no same-runtime reservation is withdrawn.
  bool load(const std::string &bytes, startup_recovery proof) {
    if (load_started_.exchange(true)) return false;
    std::string input=bytes;bool completed_changed=false;
    if(proof.completed_release&&proof.completed_pin&&proof.exclusive_writer&&proof.admission_closed) {
      auto terminal=reconcile_completed_release(bytes,*proof.completed_release);
      if(terminal){input=std::move(*terminal);completed_changed=input!=bytes;}
    }
    table next;
    if (!canonical_uuid(boot_) || (!input.empty() && !decode(input, next)))
      return false;
    std::size_t active = 0;
    for (const auto &c : next)
      for (const auto &e : c.second.records)
        if (unresolved(e) || e.value.state == "streaming") ++active;
    const bool recover = proof.exclusive_writer && proof.admission_closed && proof.runtime_quiescent &&
                         bytes.compare(0, 13, "LUMA-START-2\n") == 0 && active == 1;
    bool changed = completed_changed;
    for (auto &c : next)
      for (auto &e : c.second.records)
        if (unresolved(e) || e.value.state == "streaming") {
          const bool unclaimed = recover && !e.tombstone && !e.effects &&
              e.value.operation_revision == c.second.cursor &&
              e.intent.expected == c.second.cursor - 1 &&
              e.value.session.empty() && e.value.app.empty() && e.stream.empty() && e.value.lease.empty() &&
              ((e.value.state == "accepted" && e.value.cleanup == "none" && !e.value.cancellation_requested && e.value.error == "none") ||
               (e.value.state == "cancelling" && e.value.cleanup == "blocked" &&
                e.value.cancellation_requested && e.value.error == "recoveryPending"));
          e.value.cancellation_requested = true;
          e.value.state = unclaimed ? "cancelled" : "cancelling";
          e.value.cleanup = unclaimed ? "none" : "blocked";
          e.value.error = unclaimed ? "cancelled" : "recoveryPending";
          if (e.value.result_revision == 2147483647)
            return false;
          ++e.value.result_revision;
          changed = true;
        }
    if (changed) {
      bool ok = false;
      try {
        ok = persist_(encode(next));
      } catch (...) {
        return false;
      }
      if (!ok)
        return false;
    }
    std::lock_guard lock(state_mutex_);
    published_ = std::move(next);
    ready_ = true;
    return true;
  }
  result query(const std::string &client, const std::string &op) const {
    std::lock_guard lock(state_mutex_);
    if (!ready_)
      return rejected(op, "ioFailure");
    auto c = published_.find(client);
    if (c == published_.end())
      return base(op);
    for (const auto &e : c->second.records)
      if (e.intent.operation == op) {
        auto r = current(e, c->second.cursor);
        if (volatile_cancel_.count({client, op}) && !r.cancellation_requested) {
          r.cancellation_requested = true;
          r.state = "cancelling";
          r.cleanup = "pending";
          r.outcome = "unknown";
          r.error = "unknown";
        }
        return r;
      }
    return base(op, c->second.cursor);
  }
  std::optional<request> intent(const std::string &client, const std::string &op) const {
    std::lock_guard lock(state_mutex_);
    auto ci = published_.find(client);
    if (!ready_ || ci == published_.end())
      return std::nullopt;
    for (const auto &e : ci->second.records)
      if (e.intent.operation == op && !e.tombstone)
        return e.intent;
    return std::nullopt;
  }
  std::optional<std::string> stream_for(const std::string &client, const std::string &op) const {
    std::lock_guard lock(state_mutex_);
    auto ci = published_.find(client);
    if (!ready_ || ci == published_.end())
      return {};
    for (const auto &e : ci->second.records)
      if (e.intent.operation == op && !e.stream.empty())
        return e.stream;
    return {};
  }
  bool matches_scope(const std::string &client, const std::string &op, const std::string &session,
                     const std::string &app, const std::string &stream) const {
    std::lock_guard lock(state_mutex_);
    auto ci = published_.find(client);
    if (!ready_ || ci == published_.end() || volatile_cancel_.count({client, op}))
      return false;
    for (const auto &e : ci->second.records)
      if (e.intent.operation == op)
        return !e.value.cancellation_requested && e.value.session == session &&
               e.value.app == app && e.stream == stream &&
               (e.value.state == "executing" || e.value.state == "awaitingStream" ||
                e.value.state == "streaming");
    return false;
  }
  struct settleable_start {std::string client, operation, session, app, stream; bool blocked = false;};
  // Starts that no longer represent work in flight but still make every Begin answer busy: a cleanup left 'blocked'
  // (a restart blocks every in-flight start) and 'streaming' starts, which nothing resolves when their stream ends.
  std::vector<settleable_start> settleable_starts() const {
    std::lock_guard lock(state_mutex_);
    std::vector<settleable_start> found;
    for (const auto &client : published_)
      for (const auto &e : client.second.records) {
        const bool blocked = e.value.state == "cancelling" && e.value.cleanup == "blocked" && e.value.cancellation_requested;
        if (blocked || e.value.state == "streaming")
          found.push_back({client.first, e.intent.operation, e.value.session, e.value.app, e.stream, blocked});
      }
    return found;
  }
  // Read-only candidates; same-runtime provenance and the exact revision are
  // checked again by the durable writer, not inferred from this snapshot.
  std::vector<settleable_start> handoff_candidates() const {
    std::lock_guard lock(state_mutex_);std::vector<settleable_start> found;
    if(!ready_)return found;
    for(const auto &client:published_)for(const auto &e:client.second.records)
      if(e.created_current_runtime&&((e.value.state=="cancelling"&&e.value.cancellation_requested&&
         (e.value.cleanup=="pending"||e.value.cleanup=="blocked"))||e.value.state=="streaming"))
        found.push_back({client.first,e.intent.operation,e.value.session,e.value.app,e.stream,e.value.cleanup=="blocked"});
    return found;
  }
  std::vector<settleable_start> blocked_cleanups() const {
    auto found = settleable_starts();
    found.erase(std::remove_if(found.begin(), found.end(), [](const settleable_start &s) { return !s.blocked; }), found.end());
    return found;
  }
  bool has_active() const {
    std::lock_guard lock(state_mutex_);
    if (!ready_)
      return true;
    for (const auto &client : published_)
      for (const auto &e : client.second.records)
        if (unresolved(e) || e.value.state == "streaming")
          return true;
    return false;
  }
  bool required(const std::string &client) const {
    std::lock_guard lock(state_mutex_);
    auto c = published_.find(client);
    return !ready_ || (c != published_.end() && c->second.required);
  }
  std::size_t outstanding() {
    std::lock_guard lock(queue_mutex_);
    return outstanding_;
  }
  result begin(request q) {
    if (!native_uuid(q.client) || !canonical_uuid(q.operation) || q.expected < 0 ||
        !positive_app(q.app_id) || !one_of(q.kind, {"play", "resume", "existing"}) || !valid_existing_fields(q) ||
        (q.kind == "play" && (!q.expected_session.empty() || !q.expected_app.empty())) ||
        (q.kind == "resume" &&
         (!canonical_uuid(q.expected_session) || !canonical_uuid(q.expected_app))))
      return rejected(q.operation, "invalid");
    const auto pending_key = std::make_pair(q.client, q.operation);
    if (q.kind == "existing") {
      std::lock_guard lock(state_mutex_);
      if (volatile_cancel_.count(pending_key)) return rejected(q.operation, "cancelled");
      if (pending_existing_.size() >= queue_limit || pending_existing_.count(pending_key)) return rejected(q.operation, "busy");
      pending_existing_.emplace(pending_key, q.expected);
    }
    auto result = mutate(q.client, q.operation, [this, q, pending_key](table &next) {
      struct pending_release {
        journal *owner; std::pair<std::string, std::string> key; bool active;
        ~pending_release() { if (active) { std::lock_guard lock(owner->state_mutex_); owner->pending_existing_.erase(key); } }
      } release{this,pending_key,q.kind == "existing"};
      auto c_it = next.find(q.client);
      if (c_it == next.end() && next.size() >= 256)
        return rejected(q.operation, "limit");
      auto &c = next[q.client];
      if (auto e = find(c, q.operation)) {
        if (e->tombstone)
          return current(*e, c.cursor);
        if (e->intent.kind != q.kind || (q.kind == "existing" && e->intent.expected != q.expected) || e->intent.app_id != q.app_id ||
            e->intent.expected_session != q.expected_session ||
            e->intent.expected_app != q.expected_app || e->intent.stream_options != q.stream_options ||
            e->intent.evidence_mode != q.evidence_mode || e->intent.observation_boot != q.observation_boot ||
            e->intent.observation_epoch != q.observation_epoch || e->intent.close_operation != q.close_operation ||
            e->intent.observation_revision != q.observation_revision)
          return rejected(q.operation, "operationChanged", c.cursor);
        return current(*e, c.cursor);
      }
      if (c.cursor != q.expected)
        return rejected(q.operation, "revisionChanged", c.cursor);
      for (const auto &client : next)
        for (const auto &e : client.second.records)
          if (unresolved(e) || e.value.state == "streaming")
            return rejected(q.operation, "busy", c.cursor);
      if (c.cursor == 2147483647)
        return rejected(q.operation, "limit", c.cursor);
      entry e;
      e.intent = q;
      e.created_current_runtime = true;
      e.value = base(q.operation, ++c.cursor);
      e.value.operation_revision = c.cursor;
      e.value.result_revision = 1;
      e.value.state = "accepted";
      e.deadline = clock::now() + std::chrono::seconds(120);
      c.required = true;
      c.records.push_back(e);
      trim(c);
      return commit(std::move(next), q.client, q.operation);
    });
    if (q.kind == "existing" && (result.error == "limit" || result.error == "busy")) {
      std::lock_guard lock(state_mutex_); pending_existing_.erase(pending_key);
    }
    return result;
  }
  // This is a journal transition, not admission authorization. The native
  // caller must hold a sticky, exact successor reservation and have excluded
  // the close/Force worker, the old cleanup worker, RTSP and guardian effects
  // before invoking it. No lifecycle mutex is held during durable I/O.
  struct existing_handoff {
    std::string boot, client, operation, session, app, stream;
    std::int32_t result_revision = 0;
  };
  result handoff_existing(request q, existing_handoff proof) {
    if (q.kind != "existing" || !valid_existing_fields(q) || !native_uuid(q.client) ||
        !canonical_uuid(q.operation) || q.expected < 0 || !positive_app(q.app_id))
      return rejected(q.operation, "invalid");
    const auto key = std::make_pair(q.client, q.operation);
    {
      std::lock_guard lock(state_mutex_);
      if (volatile_cancel_.count(key)) return rejected(q.operation, "cancelled");
      if (pending_existing_.size() >= queue_limit || pending_existing_.count(key))
        return rejected(q.operation, "busy");
      pending_existing_.emplace(key, q.expected);
    }
    auto result = mutate(q.client, q.operation, [this, q, proof, key](table &next) {
      struct pending_release {
        journal *owner; std::pair<std::string, std::string> key;
        ~pending_release() { std::lock_guard lock(owner->state_mutex_); owner->pending_existing_.erase(key); }
      } release{this,key};
      auto ci = next.find(q.client);
      if (ci == next.end() || proof.boot != boot_ || proof.client != q.client ||
          proof.operation == q.operation || !native_uuid(proof.session) || !native_uuid(proof.app) ||
          !positive_app(proof.stream)) return rejected(q.operation, "operationChanged");
      auto &c = ci->second;
      auto *old = find(c, proof.operation);
      if (auto *existing = find(c, q.operation)) {
        const auto &prior = existing->intent;
        const bool same = !existing->tombstone && prior.kind == q.kind && prior.expected == q.expected &&
          prior.app_id == q.app_id && prior.expected_session == q.expected_session &&
          prior.expected_app == q.expected_app && prior.stream_options == q.stream_options &&
          prior.evidence_mode == q.evidence_mode && prior.observation_boot == q.observation_boot &&
          prior.observation_epoch == q.observation_epoch && prior.observation_revision == q.observation_revision &&
          prior.close_operation == q.close_operation;
        if (!same || !old || !old->created_current_runtime || proof.result_revision == 2147483647 ||
            old->value.result_revision != proof.result_revision + 1 || old->value.state != "cancelled" ||
            old->value.cleanup != "verified" || !old->value.game_preserved ||
            old->value.session != proof.session || old->value.app != proof.app || old->stream != proof.stream)
          return rejected(q.operation, "operationChanged", c.cursor);
        return current(*existing, c.cursor);
      }
      if (c.cursor != q.expected) return rejected(q.operation, "operationChanged", c.cursor);
      const bool cancelled_cleanup=old&&old->value.state=="cancelling"&&old->value.cancellation_requested&&
          (old->value.cleanup=="blocked"||old->value.cleanup=="pending");
      const bool quiescent_stream=old&&old->value.state=="streaming"&&!old->value.cancellation_requested;
      if (!old || !old->created_current_runtime || old->tombstone || old->value.result_revision != proof.result_revision ||
          (!cancelled_cleanup&&!quiescent_stream) ||
          old->value.session != proof.session || old->value.app != proof.app || old->stream != proof.stream ||
          old->intent.app_id != q.app_id || lower_uuid(proof.app) != q.expected_app ||
          (q.evidence_mode == "closeBound" && lower_uuid(proof.session) != q.expected_session))
        return rejected(q.operation, "operationChanged", c.cursor);
      for (const auto &client : next) for (const auto &e : client.second.records)
        if ((unresolved(e) || e.value.state == "streaming") &&
            (&e != old)) return rejected(q.operation, "busy", c.cursor);
      if (c.cursor == 2147483647 || old->value.result_revision == 2147483647)
        return rejected(q.operation, "limit", c.cursor);
      // The caller's effect proof says cleanup completed and game is alive;
      // it does not assert that the game closed or infer its past account.
      old->value.state = "cancelled"; old->value.cleanup = "verified";old->value.cancellation_requested=true;
      old->value.error = "none"; old->value.game_preserved = true;
      old->effects = false; ++old->value.result_revision;
      entry e; e.intent = q; e.created_current_runtime = true; e.value = base(q.operation, ++c.cursor);
      e.value.operation_revision = c.cursor; e.value.result_revision = 1;
      e.value.state = "accepted"; e.deadline = clock::now() + std::chrono::seconds(120);
      c.required = true; c.records.push_back(std::move(e)); trim(c);
      auto committed=commit(std::move(next), q.client, q.operation);
      // A concurrent old-operation Cancel can install its volatile fence
      // before this writer commits. Once the exact old row is durably terminal,
      // retain no obsolete fence that could exhaust the bounded cancel table.
      {std::lock_guard lock(state_mutex_);
       auto owner=published_.find(q.client);
       if(owner!=published_.end())if(const auto *published_old=find(owner->second,proof.operation))
         if(published_old->value.state=="cancelled"&&published_old->value.cleanup=="verified")
           volatile_cancel_.erase({q.client,proof.operation});}
      return committed;
    });
    // Queue refusal does not run the closure. Unknown may be a timed-out
    // writer still running, so only that closure may remove its marker.
    if (result.error == "limit" || result.error == "busy") {
      std::lock_guard lock(state_mutex_); pending_existing_.erase(key);
    }
    return result;
  }
private:
  std::optional<result> admit_cancel(const std::string &client, const std::string &op,
                                    std::int32_t expected, const std::string &reason) {
    if (!one_of(reason, {"none", "expired"})) return rejected(op, "invalid");
    if (!native_uuid(client) || !canonical_uuid(op) || expected < 0)
      return rejected(op, "invalid");
    {
      std::lock_guard lock(state_mutex_);
      auto ci = published_.find(client);
      if (ci != published_.end() && find(ci->second, op)) {
        auto e = find(ci->second, op);
        if (e->intent.expected != expected)
          return rejected(op, "operationChanged", ci->second.cursor);
        if (e->value.state == "cancelled" || e->value.state == "failed" ||
            e->value.cancellation_requested)
          return current(*e, ci->second.cursor);
        if (volatile_cancel_.size() >= queue_limit && !volatile_cancel_.count({client, op}))
          return rejected(op, "limit", ci->second.cursor);
        volatile_cancel_.insert({client, op});
      } else if (auto pending = pending_existing_.find({client, op}); pending != pending_existing_.end()) {
        if (pending->second != expected) return rejected(op, "operationChanged", ci == published_.end() ? 0 : ci->second.cursor);
        if (volatile_cancel_.size() >= queue_limit && !volatile_cancel_.count({client, op})) return rejected(op, "limit");
        volatile_cancel_.insert({client, op});
        pending_existing_cancel_.insert({client, op});
      }
    }
    return {};
  }
  result apply_cancel(table &next, const std::string &client, const std::string &op,
                      std::int32_t expected, const std::string &reason) {
          auto ci = next.find(client);
          if (ci == next.end() && next.size() >= 256)
            return rejected(op, "limit");
          auto &c = next[client];
          auto e = find(c, op);
          if (!e) {
            if (c.cursor != expected)
              return rejected(op, "revisionChanged", c.cursor);
            bool existing_cancel = false;
            { std::lock_guard lock(state_mutex_); existing_cancel = pending_existing_cancel_.count({client, op}) != 0; }
            for (const auto &other : c.records)
              if (unresolved(other) && !existing_cancel)
                return rejected(op, "busy", c.cursor);
            if (c.cursor == 2147483647)
              return rejected(op, "limit", c.cursor);
            entry tomb;
            tomb.intent = {client, op, expected, "", "", "", ""};
            tomb.tombstone = true;
            tomb.value = base(op, ++c.cursor);
            tomb.value.operation_revision = c.cursor;
            tomb.value.result_revision = 1;
            tomb.value.state = "cancelled";
            tomb.value.cancellation_requested = true;
            c.required = true;
            c.records.push_back(tomb);
            trim(c);
          } else {
            if (e->intent.expected != expected)
              return rejected(op, "operationChanged", c.cursor);
            if (e->value.state == "cancelled" || e->value.state == "failed" ||
                e->value.cancellation_requested)
              return current(*e, c.cursor);
            if (e->value.result_revision == 2147483647)
              return rejected(op, "limit", c.cursor);
            ++e->value.result_revision;
            e->value.cancellation_requested = true;
            e->value.error = reason;
            e->value.state = e->effects ? "cancelling" : "cancelled";
            e->value.cleanup = e->effects ? "pending" : "none";
          }
          auto committed = commit(std::move(next), client, op);
          if (committed.cancellation_requested) {
            std::lock_guard lock(state_mutex_); pending_existing_cancel_.erase({client, op});
          }
          return committed;
  }
public:
  std::shared_future<result> cancel_async(const std::string &client, const std::string &op,
      std::int32_t expected, const std::string &reason = "none") {
    if(auto result=admit_cancel(client,op,expected,reason)) return ready_result(*result);
    return enqueue_mutation(client,op,[this,client,op,expected,reason](table &next){
      return apply_cancel(next,client,op,expected,reason);
    },client+op);
  }
  result cancel(const std::string &client, const std::string &op, std::int32_t expected,
                const std::string &reason = "none") {
    if(auto result=admit_cancel(client,op,expected,reason)) return *result;
    return mutate(client,op,[this,client,op,expected,reason](table &next){
      return apply_cancel(next,client,op,expected,reason);
    },client+op);
  }
  // Snapshot only: no writer, lifecycle or display waits. The expiry scheduler
  // calls the ordinary durable Cancel path outside this lock. A late commit
  // cannot erase its cancellation fence. Streaming has no start deadline.
  std::vector<request> expired(std::chrono::steady_clock::time_point now = clock::now()) const {
    std::vector<request> due;
    std::lock_guard lock(state_mutex_);
    if (!ready_) return due;
    for (const auto &client : published_)
      for (const auto &e : client.second.records)
        if (!e.value.cancellation_requested && e.deadline != clock::time_point{} &&
            now >= e.deadline &&
            one_of(e.value.state, {"accepted", "executing", "awaitingStream"})) {
          due.push_back(e.intent);
          if (due.size() == queue_limit) return due;
        }
    return due;
  }
  // Private native attestation: the caller already withdrew this exact
  // lifecycle reservation before any proc/guardian/RTSP entry. Never use this
  // for a started effect, restart inference, missing lease, or missing file.
  result finish_no_effects(const std::string &client, const std::string &op,
      const std::string &session, const std::string &app, const std::string &stream, bool game_preserved) {
    return mutate(client, op, [this, client, op, session, app, stream, game_preserved](table &next) {
      auto ci = next.find(client);
      if (ci == next.end()) return rejected(op, "operationChanged");
      auto &c = ci->second; auto e = find(c, op);
      if (!e || e->value.session != session || e->value.app != app || e->stream != stream ||
          !e->value.lease.empty() || !e->value.cancellation_requested)
        return rejected(op, "operationChanged", c.cursor);
      if (e->value.state == "cancelled") return current(*e, c.cursor);
      if (e->value.result_revision == 2147483647) return rejected(op, "limit", c.cursor);
      e->effects = false; e->value.state = "cancelled"; e->value.cleanup = "none";
      e->value.game_preserved = game_preserved; ++e->value.result_revision;
      return commit(std::move(next), client, op);
    });
  }
  bool effect_allowed(const std::string &client, const std::string &op) const {
    std::lock_guard lock(state_mutex_);
    if (!ready_ || volatile_cancel_.count({client, op}))
      return false;
    auto ci = published_.find(client);
    if (ci == published_.end())
      return false;
    for (const auto &e : ci->second.records)
      if (e.intent.operation == op)
        return !e.value.cancellation_requested &&
               (e.value.state == "executing" || e.value.state == "awaitingStream" ||
                e.value.state == "streaming") &&
               (e.value.state == "streaming" || clock::now() < e.deadline);
    return false;
  }
  result claim(const std::string &client, const std::string &op, std::int32_t revision,
               const std::string &session, const std::string &app, const std::string &stream) {
    if (!native_uuid(session) || !native_uuid(app) || !positive_app(stream))
      return rejected(op, "invalid");
    return mutate(client, op, [this, client, op, revision, session, app, stream](table &next) {
      auto ci = next.find(client);
      if (ci == next.end())
        return rejected(op, "operationChanged");
      auto &c = ci->second;
      auto e = find(c, op);
      if (!e || e->value.result_revision != revision || e->value.state != "accepted")
        return rejected(op, "operationChanged", c.cursor);
      {
        std::lock_guard lock(state_mutex_);
        if (volatile_cancel_.count({client, op}))
          return rejected(op, "cancelled", c.cursor);
      }
      if (clock::now() >= e->deadline)
        return rejected(op, "expired", c.cursor);
      if (e->intent.kind == "existing" && lower_uuid(app) != e->intent.expected_app)
        return rejected(op, "sessionChanged", c.cursor);
      if (e->intent.kind == "resume" && (lower_uuid(session) != e->intent.expected_session ||
                                         lower_uuid(app) != e->intent.expected_app))
        return rejected(op, "sessionChanged", c.cursor);
      if (revision == 2147483647)
        return rejected(op, "limit", c.cursor);
      e->value.session = session;
      e->value.app = app;
      e->stream = stream;
      e->effects = true;
      e->deadline = clock::now() + std::chrono::seconds(120);
      e->value.state = "executing";
      ++e->value.result_revision;
      return commit(std::move(next), client, op);
    });
  }
  result bind_lease(const std::string &client, const std::string &op, const std::string &session,
                    const std::string &app, const std::string &stream, const std::string &lease) {
    if (lease.size() != 32 || lease.find_first_not_of("0123456789abcdef") != std::string::npos)
      return rejected(op, "invalid");
    return mutate(client, op, [this, client, op, session, app, stream, lease](table &next) {
      auto ci = next.find(client);
      if (ci == next.end())
        return rejected(op, "operationChanged");
      auto &c = ci->second;
      auto e = find(c, op);
      if (!e || e->value.session != session || e->value.app != app || e->stream != stream ||
          !e->effects)
        return rejected(op, "operationChanged", c.cursor);
      if (!e->value.lease.empty())
        return e->value.lease == lease ? current(*e, c.cursor)
                                       : rejected(op, "sessionChanged", c.cursor);
      if (e->value.result_revision == 2147483647)
        return rejected(op, "limit", c.cursor);
      e->value.lease = lease;
      ++e->value.result_revision;
      return commit(std::move(next), client, op);
    });
  }
  result transition(const std::string &client, const std::string &op, std::int32_t revision,
                    const std::string &state, const std::string &lease) {
    if (!one_of(state, {"awaitingStream", "streaming"}) ||
        (!lease.empty() &&
         (lease.size() != 32 || lease.find_first_not_of("0123456789abcdef") != std::string::npos)))
      return rejected(op, "invalid");
    return mutate(client, op, [this, client, op, revision, state, lease](table &next) {
      auto ci = next.find(client);
      if (ci == next.end())
        return rejected(op, "operationChanged");
      auto &c = ci->second;
      auto e = find(c, op);
      if (!e || e->value.result_revision != revision || e->value.cancellation_requested ||
          e->value.state == "cancelled" || e->value.state == "failed")
        return rejected(op, "operationChanged", c.cursor);
      {
        std::lock_guard lock(state_mutex_);
        if (volatile_cancel_.count({client, op}))
          return rejected(op, "cancelled", c.cursor);
      }
      if (revision == 2147483647)
        return rejected(op, "limit", c.cursor);
      e->value.state = state;
      e->value.lease = lease;
      ++e->value.result_revision;
      return commit(std::move(next), client, op);
    });
  }
  result finish(const std::string &client, const std::string &op, bool verified,
                bool game_preserved, const std::string &reason = "privacyApprovalRequired") {
    return mutate(client, op, [this, client, op, verified, game_preserved, reason](table &next) {
      auto ci = next.find(client);
      if (ci == next.end())
        return rejected(op, "operationChanged");
      auto &c = ci->second;
      auto e = find(c, op);
      if (!e || !e->value.cancellation_requested)
        return rejected(op, "operationChanged", c.cursor);
      if (e->value.state == "cancelled")
        return current(*e, c.cursor);
      if (e->value.result_revision == 2147483647)
        return rejected(op, "limit", c.cursor);
      e->value.cleanup = verified ? "verified" : "blocked";
      e->value.state = verified ? "cancelled" : "cancelling";
      e->value.error = verified ? "none" : reason;
      e->value.game_preserved = game_preserved;
      ++e->value.result_revision;
      return commit(std::move(next), client, op);
    });
  }
};
} // namespace luma::start_intent
