#pragma once
#include <chrono>
#include <cstddef>
#include <condition_variable>
#include <mutex>

namespace luma {
// Slots disappear before stop/join completes. Count those transferred owners so
// an empty slot set cannot acknowledge stream termination prematurely.
class stream_drains {
  std::mutex mutex;
  std::condition_variable complete;
  std::size_t count=0;
  bool failed=false;
public:
  // Begin while holding the slot lock, before publishing the removal.
  void begin(){std::lock_guard lock(mutex);++count;}
  void finish(bool joined){
    {std::lock_guard lock(mutex);if(!joined)failed=true;--count;}
    complete.notify_all();
  }
  bool pending(){std::lock_guard lock(mutex);return count!=0||failed;}
  // Never called while holding a lifecycle or slot lock.
  bool await(std::chrono::milliseconds timeout){
    std::unique_lock lock(mutex);
    return complete.wait_for(lock,timeout,[&]{return count==0;})&&!failed;
  }
};
} // namespace luma
