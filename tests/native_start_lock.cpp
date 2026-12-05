#include <cstdlib>
#include <iostream>
#include <string>
#include "src/luma_session_fence.h"
using namespace std::chrono_literals;
static int failures = 0;
static void check(bool condition, const char *name) {
  std::cout << (condition ? "PASS " : "FAIL ") << name << "\n";
  if (!condition) ++failures;
}
int main() {
  const auto t0 = std::chrono::steady_clock::now();
  {
    luma::session_fence fence;
    fence.begin_start_operation("op-1", t0);
    check(fence.start_pending(t0 + 1s), "a fresh start owns the lock");
    check(fence.begin_end("s", "a", "o") == luma::end_result::busy, "leave is busy while the start owns the lock");
    fence.finish_start_operation("op-other");
    check(fence.start_pending(t0 + 2s), "another operation cannot release the lock");
    fence.finish_start_operation("op-1");
    check(!fence.start_pending(t0 + 2s), "a streaming start releases its own lock");
    check(fence.begin_end("s", "a", "o") == luma::end_result::inactive, "leave is no longer busy after the start streamed");
  }
  {
    luma::session_fence fence;
    fence.begin_start_operation("op-2", t0);
    check(fence.start_pending(t0 + 119s), "the lock is still held inside its lifetime");
    check(!fence.start_pending(t0 + 121s), "a lock stuck past its lifetime is released without a Host restart");
    check(fence.start_operation.empty(), "the stale operation name is cleared");
    check(fence.begin_end("s", "a", "o") == luma::end_result::inactive, "a stale start no longer blocks leave");
  }
  {
    luma::session_fence fence;
    fence.begin_start_operation("op-3", t0);
    fence.opened({"s", "a", "1", "game", "o"});
    check(!fence.begin_detached_force("close", "s", "o", fence.relationship_generation), "a detached force close waits for a pending start");
    fence.finish_start_operation("op-3");
    check(fence.begin_end("s", "a", "o") == luma::end_result::started, "the owner can leave its live session once the start finished");
  }
  std::cout << (failures ? "FAILED" : "native start lock checks passed") << "\n";
  return failures ? 1 : 0;
}
