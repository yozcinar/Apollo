#include <cassert>
#include <iostream>
#include <stdexcept>
#include <future>
#include <atomic>
#include "src/luma_close_worker.h"
#include "src/luma_session_fence.h"
struct Effects {
 int stage=0,released=0,pending=0;bool restore_ok=true,detach_ok=true,throws=false,close_ok=true;bool restored=false,detached=false,requested=false;
 bool stop_streams(){assert(stage==0);stage=1;return true;}
 bool request_close(){assert(stage==1);requested=true;stage=2;return close_ok;}
 bool restore_display(){assert(requested&&stage==2);stage=3;if(throws)throw std::runtime_error("guardian exception");restored=restore_ok;return restored;}
 void display_restore_pending(){++pending;}
 bool detach(){assert(requested&&stage==3);if(!detach_ok)return false;detached=true;stage=4;return true;}
 luma::close_worker::result wait_close(){assert(requested&&detached&&released>0);stage=5;return luma::close_worker::result::stopped;}
 void release_fence(){++released;}
 void complete(luma::close_worker::result result,const char*){if(result==luma::close_worker::result::stopped)assert(requested&&detached);}
};
int main(){
 Effects success;luma::close_worker::run(success);assert(success.stage==5&&success.released>0);
 Effects delayed;delayed.restore_ok=false;luma::close_worker::run(delayed);assert(delayed.released>0&&delayed.stage==5&&delayed.detached&&delayed.requested&&delayed.pending==1&&!delayed.restored);
 Effects detach_fail;detach_fail.detach_ok=false;luma::close_worker::run(detach_fail);assert(detach_fail.released>0&&detach_fail.restored&&!detach_fail.detached);
 Effects exception;exception.throws=true;luma::close_worker::run(exception);assert(exception.released>0&&exception.detached&&exception.requested&&exception.pending==1);
 Effects no_close;no_close.close_ok=false;luma::close_worker::run(no_close);assert(no_close.requested&&!no_close.detached&&no_close.released>0);
 luma::session_fence fence;fence.opened({"session","app","1","Game","owner"});
 assert(fence.begin_owned_end("op","session","app","owner")==luma::end_result::started);
 assert(fence.close_recovery_pending&&fence.suppress_reaping());
 fence.finish_owned_end("other","session","owner");assert(fence.closing);
 fence.finish_owned_end("op","session","owner");assert(!fence.closing&&fence.close_recovery_pending);
 assert(fence.begin_owned_end("retry","session","app","owner")==luma::end_result::started);
 fence.close_display_restored("session","owner");assert(!fence.close_recovery_pending);
 fence.cleared();fence.finish_owned_end("retry","session","owner");assert(!fence.closing&&!fence.suppress_reaping());
 fence.close_recovery_pending=true;fence.recovery_session="session";fence.recovery_owner="owner";
 assert(!fence.begin_detached_force("wrong","session","foreign",fence.relationship_generation));
 assert(fence.begin_detached_force("pending-force","session","owner",fence.relationship_generation));
 fence.finish_owned_end("pending-force","session","owner");fence.close_display_restored("session","owner");
 const auto generation=fence.relationship_generation;
 assert(fence.begin_detached_force("force","session","owner",generation));fence.finish_owned_end("force","session","owner");
 fence.opened({"successor","app","1","Game","foreign"});fence.cleared();
 assert(!fence.begin_detached_force("stale","session","owner",generation));assert(!fence.closing);
 luma::session_fence legacy;legacy.opened({"legacy-session","app","1","Game","owner"});
 assert(legacy.begin_end("legacy-session","app","owner")==luma::end_result::started);
 luma::display_owner legacy_display{"legacy-session","app","owner","stream"};
 assert(!legacy.can_reconcile_recovery(legacy_display));legacy.finish_end();
 assert(legacy.can_reconcile_recovery(legacy_display));
 assert(!legacy.can_reconcile_recovery({"foreign","app","owner","stream"}));
 legacy.close_display_restored("legacy-session","owner");assert(!legacy.suppress_reaping());
 bool called=false;fence.close_recovery_pending=true;if(!fence.suppress_reaping())called=true;assert(!called);
 std::cout<<"PASS actual native close worker failure-finally, independent restoration, retry, reaper and successor force fence\n";
}
