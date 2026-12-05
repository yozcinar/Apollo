#pragma once
namespace luma::close_worker {
enum class result {stopped,needs_force,failed};
// The same orchestration runs in production and in injected-effect tests.
// Fence release is owned/idempotent, including exceptions and restore failure.
template<class Effects> void run(Effects&effects){
 struct release {Effects&value;~release(){value.release_fence();}} finally{effects};
 try {
  if(!effects.stop_streams()){effects.complete(result::failed,"sessionChanged");return;}
  if(!effects.request_close()){effects.complete(result::failed,"identityUnavailable");return;}
  // Issuing close is independent of recovery. The guardian keeps ownership of
  // the leased display and retries while the exact process/session can retire.
  bool restored=false;try{restored=effects.restore_display();}catch(...){}
  if(!restored)effects.display_restore_pending();
  if(!effects.detach()){effects.complete(result::failed,"cleanupFailed");return;}
  effects.release_fence(); // All close effects issued before successor admission.
  const auto state=effects.wait_close();effects.complete(state,state==result::stopped?"none":state==result::needs_force?"gameDidNotExit":"identityUnavailable");
 }catch(...){effects.complete(result::failed,"ioFailure");}
}
}
