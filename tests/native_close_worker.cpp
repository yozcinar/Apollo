#include <cassert>
#include <iostream>
#include <stdexcept>
#include <future>
#include <atomic>
#include "src/luma_close_worker.h"
#include "src/luma_session_fence.h"
struct Effects {
 int stage=0,released=0,cleanup_calls=0;bool restore_ok=true,detach_ok=true,throws=false;bool restored=false,detached=false;
 bool stop_streams(){assert(stage==0);stage=1;return true;}
 bool restore_display(){assert(stage==1);if(throws)throw std::runtime_error("guardian exception");if(!restore_ok)return false;restored=true;stage=2;return true;}
 bool detach(){assert(restored);if(!detach_ok)return false;detached=true;stage=3;return true;}
 bool request_close(){assert(restored&&detached&&stage==3);stage=4;return true;}
 luma::close_worker::result wait_close(){assert(restored&&detached&&released>0);stage=5;return luma::close_worker::result::stopped;}
 void release_fence(){++released;}
 void complete(luma::close_worker::result result,const char*){if(result==luma::close_worker::result::stopped)assert(restored&&detached);}
};
int main(){
 Effects success;luma::close_worker::run(success);assert(success.stage==5&&success.released>0);
 Effects delayed;delayed.restore_ok=false;luma::close_worker::run(delayed);assert(delayed.released>0&&delayed.stage==1&&!delayed.detached);
 Effects detach_fail;detach_fail.detach_ok=false;luma::close_worker::run(detach_fail);assert(detach_fail.released>0&&detach_fail.restored&&!detach_fail.detached);
 Effects exception;exception.throws=true;luma::close_worker::run(exception);assert(exception.released>0&&!exception.detached);
 luma::session_fence fence;fence.opened({"session","app","1","Game","owner"});
 assert(fence.begin_owned_end("op","session","app","owner")==luma::end_result::started);
 assert(fence.close_recovery_pending&&fence.suppress_reaping());
 fence.finish_owned_end("other","session","owner");assert(fence.closing);
 fence.finish_owned_end("op","session","owner");assert(!fence.closing&&fence.close_recovery_pending);
 assert(fence.begin_owned_end("retry","session","app","owner")==luma::end_result::started);
 fence.close_display_restored("session","owner");assert(!fence.close_recovery_pending);
 fence.cleared();fence.finish_owned_end("retry","session","owner");assert(!fence.closing&&!fence.suppress_reaping());
 const auto generation=fence.relationship_generation;
 assert(fence.begin_detached_force("force","session","owner",generation));fence.finish_owned_end("force","session","owner");
 fence.opened({"successor","app","1","Game","foreign"});fence.cleared();
 assert(!fence.begin_detached_force("stale","session","owner",generation));assert(!fence.closing);
 bool called=false;fence.close_recovery_pending=true;if(!fence.suppress_reaping())called=true;assert(!called);
 std::cout<<"PASS actual native close worker failure-finally, restoration ordering, retry, reaper and successor force fence\n";
}
