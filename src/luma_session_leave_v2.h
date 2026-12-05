#pragma once
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
#include "luma_leave_protocol.h"
#include "luma_display_guard.h"
#include "process.h"
#include "nvhttp.h"
#include "rtsp.h"

namespace luma::leave_v2 {
inline receipts history;
inline json action(const std::string& raw){
  auto parsed=parse_request(raw);const auto& fingerprint=parsed.fingerprint;auto request=std::move(parsed.scope);
  const auto owner=nvhttp::managed_start_owner(fingerprint,true);
  if(!owner)return reply(request,failure("unauthorized"));
  request.owner=*owner;
  const auto attempt=history.begin(request);
  if(!attempt.acquired)return reply(request,attempt.reply);
  struct effects {
    const intent& request;const std::string& fingerprint;
    display_owner display;unsigned long long generation=0;
    bool stream_effects=false;std::optional<luma::start_intent::journal::release_binding> completion;
    bool authorized()const{return nvhttp::managed_start_owner(fingerprint,true)==std::optional<std::string>{request.owner};}
    bool still_fenced()const{
      const auto& fence=proc::managed_session;const auto current=fence.current;
      const bool exact_lease=(display_guard::active_token==request.lease&&display_guard::active_owner==display)||
        (display_guard::active_token.empty()&&display_guard::released(request.lease,display));
      return fence.closing&&fence.close_operation==request.operation&&fence.closing_session==request.session&&
        fence.closing_owner==request.owner&&fence.relationship_generation==generation&&
        exact_lease&&display.session_matches(current.session,current.app,current.owner)&&proc::proc.owns_session_display(display);
    }
    result reserve(){
      std::lock_guard lifecycle(proc::managed_session.mutex);
      if(!authorized())return failure("unauthorized");
      auto& fence=proc::managed_session;const auto current=fence.snapshot();display=display_guard::active_owner;
      // After a disconnect the guardian restores the display on its own once the grace period ends, which
      // clears the active owner while the paused session still exists. The session keeps its display owner,
      // so Leave can still retire it exactly (the restoration receipt below proves the lease is gone).
      if(display.empty()&&display_guard::active_token.empty())display=proc::proc.session_display_owner();
      // A resumed session can retain the same session/app/client with a new
      // stream owner. A historical lease must never retire that successor.
      const bool restored=current.session.empty()?
        display_guard::released_session(request.lease,request.session,request.app,request.owner):
        display_guard::released(request.lease,display);
      // Slot inspection is bounded under lifecycle->slot lock order. Admission
      // uses the same lifecycle lock; stream stop/join is never performed here.
      const observation observed{current.session,current.app,current.owner,display_guard::active_token,
        fence.closing||fence.preparing_display||fence.close_recovery_pending||fence.start_pending(),
        rtsp_stream::active_or_draining(),
        display.session_matches(request.session,request.app,request.owner)&&proc::proc.owns_session_display(display),restored};
      const auto admission=admit(request,observed);
      if(admission.outcome!="reserved")return admission;
      if(fence.begin_owned_end(request.operation,request.session,request.app,request.owner)!=end_result::started)return {};
      generation=fence.relationship_generation;
      auto captured=nvhttp::capture_completed_start_release(display.client,display.session,display.app,display.stream,request.lease);
      if(!captured.known){fence.finish_owned_end(request.operation,request.session,request.owner);return failure("nativeUnavailable");}
      completion=std::move(captured.binding);return admission;
    }
    bool stop_streams(){
      if(!authorized()||!rtsp_stream::prepare_close(display))return false;
      stream_effects=true;rtsp_stream::terminate_sessions();
      if(!rtsp_stream::await_drained())throw std::runtime_error("Stream teardown still pending");
      return true;
    }
    bool request_restore(){
      // DPI readback and the cross-process lease gate can wait: do both outside
      // lifecycle/RTSP locks, then fence the nonblocking release signal again.
      display_guard::capture_release_preferences(request.lease,display);
      if(completion&&!display_guard::attach_release_binding(*completion))return false;
      std::lock_guard lifecycle(proc::managed_session.mutex);
      if(!authorized()||!still_fenced())return false;
      if(display_guard::active_token.empty())return display_guard::released(request.lease,display);
      return display_guard::signal_release(request.lease,display);
    }
    bool detach(){
      std::shared_ptr<void> held;
      {std::lock_guard lifecycle(proc::managed_session.mutex);
        if(!authorized()||!still_fenced())return false;
        // No graceful-close or force path: the existing safe detach clears the
        // exact job's kill-on-close flag and leaves the running game alive.
        held=proc::proc.detach_closed_session(display,false);
      }
      if(!held)return false;
      if(completion){
        // Opportunistic durable success; a completed lease may already be gone.
        // The live job still carries the successful exact detach as memory proof.
        (void)display_guard::attach_release_binding(*completion,true,true);
        if(!nvhttp::queue_completed_start_release(*completion,true))return false;
      }
      return true; // handle detach/destruction occurs outside lifecycle
    }
    bool restored()const{return display_guard::released(request.lease,display);}
    void release_fence(){
      std::lock_guard lifecycle(proc::managed_session.mutex);auto& fence=proc::managed_session;
      if(fence.close_operation==request.operation&&fence.closing_session==request.session&&fence.closing_owner==request.owner){
        // Admission with no stream effects must not strand recovery ownership.
        if(!stream_effects)fence.close_display_restored(request.session,request.owner);
        fence.finish_owned_end(request.operation,request.session,request.owner);
      }
    }
  } callbacks{request,fingerprint};
  result value;
  try{value=execute(callbacks);}catch(...){value=failure("nativeUnavailable");}
  history.complete(request,value);return reply(request,value);
}
} // namespace luma::leave_v2
#endif
