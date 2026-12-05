#pragma once
#include "luma_start_journal.h"
#include <filesystem>
#include <fstream>
#ifdef _WIN32
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>
#endif
namespace luma::start_intent {
// One native-owned fixed filename in the existing isolated native data root.
// Callers never supply a peer-controlled filename. All writes are bounded and
// are made by journal's single writer, without holding a lifecycle/state lock.
class journal_file {
  std::filesystem::path path_;

public:
  explicit journal_file(const std::filesystem::path &owned_root)
      : path_(owned_root / "luma-start-intents-v1.bin") {}
  bool read(std::string &bytes) const {
    bytes.clear();
    std::error_code ec;
    const auto exists = std::filesystem::exists(path_, ec);
    if (ec)
      return false;
    if (!exists)
      return true;
    const auto size = std::filesystem::file_size(path_, ec);
    if (ec || size == 0 || size > disk_limit)
      return false;
    std::ifstream file(path_, std::ios::binary);
    if (!file)
      return false;
    bytes.resize(std::size_t(size));
    file.read(bytes.data(), std::streamsize(size));
    return bool(file) && file.peek() == std::char_traits<char>::eof();
  }
  bool write(const std::string &bytes) const {
    if (bytes.empty() || bytes.size() > disk_limit)
      return false;
    auto temporary = path_;
    temporary += ".tmp";
#ifdef _WIN32
    const auto handle = CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr);
    if (handle == INVALID_HANDLE_VALUE)
      return false;
    DWORD written = 0;
    const bool flushed = WriteFile(handle, bytes.data(), DWORD(bytes.size()), &written, nullptr) &&
                         written == bytes.size() && FlushFileBuffers(handle);
    const bool closed = CloseHandle(handle);
    if (!flushed || !closed) {
      DeleteFileW(temporary.c_str());
      return false;
    }
    // MOVEFILE_WRITE_THROUGH covers the atomic name replacement. Never remove
    // the previous committed journal first; a failed replace keeps it intact.
    if (!MoveFileExW(temporary.c_str(), path_.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
      DeleteFileW(temporary.c_str());
      return false;
    }
    return true;
#else
    const int fd = ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
      return false;
    std::size_t p = 0;
    bool ok = true;
    while (p < bytes.size()) {
      const auto n = ::write(fd, bytes.data() + p, bytes.size() - p);
      if (n < 0 && errno == EINTR)
        continue;
      if (n <= 0) {
        ok = false;
        break;
      }
      p += std::size_t(n);
    }
    ok = (ok && ::fsync(fd) == 0);
    if (::close(fd) != 0)
      ok = false;
    if (!ok || ::rename(temporary.c_str(), path_.c_str()) != 0) {
      ::unlink(temporary.c_str());
      return false;
    }
    const int directory = ::open(path_.parent_path().c_str(), O_RDONLY);
    if (directory < 0)
      return false;
    ok = ::fsync(directory) == 0;
    if (::close(directory) != 0)
      ok = false;
    return ok;
#endif
  }
};
} // namespace luma::start_intent
