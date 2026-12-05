#pragma once
#include <atomic>
#include <cstdint>
namespace luma::audio_diagnostics {
inline std::atomic<std::uint64_t> captured{0},non_silent{0},encoded{0},sent{0},timeouts{0};
inline bool report(std::uint64_t counter){return counter==1||counter%4096==0;}
}
