#pragma once
#include <algorithm>
#include <cstdint>
#include <istream>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>
#include <nlohmann/json.hpp>

namespace luma::runtime_observation {
inline nlohmann::json read_catalog(std::istream &input) {
  std::vector<std::set<std::string>> objects;
  return nlohmann::json::parse(input, [&objects](int, nlohmann::json::parse_event_t event, nlohmann::json &value) {
    using event_type = nlohmann::json::parse_event_t;
    if (event == event_type::object_start) objects.emplace_back();
    else if (event == event_type::object_end) objects.pop_back();
    else if (event == event_type::key && !objects.back().insert(value.get<std::string>()).second)
      throw std::runtime_error("Duplicate identity field");
    return true;
  });
}
struct binding {
  std::string uuid, origin, app_type;
  std::vector<std::wstring> paths;
};
struct catalog { bool complete = false; std::vector<binding> games; };

// The writer's valid flag retains its original complete-catalog meaning. Only
// the explicit partial marker authorizes observing an incomplete, but fully
// validated and untruncated, identity catalog. An old invalid file stays invalid.
template<class UUIDKey, class DecodePath, class PathLess>
catalog parse_catalog(const nlohmann::json &data, UUIDKey uuid_key,
                      DecodePath decode_path, PathLess path_less) {
  if (!data.is_object() || !data.at("version").is_number_integer() ||
      data.at("version").get<int>() != 1 || !data.at("valid").is_boolean() ||
      !data.at("games").is_array() || data.at("games").size() > 512)
    throw std::runtime_error("Invalid identity catalog");
  catalog result;
  const bool valid = data.at("valid").get<bool>();
  const auto marker = data.find("identityCoverage");
  if (marker == data.end()) {
    if (!valid) throw std::runtime_error("Unverified identity coverage");
    result.complete = true;
  } else {
    if (!marker->is_string()) throw std::runtime_error("Invalid identity coverage");
    const auto coverage = marker->get<std::string>();
    if (coverage == "complete" && valid) result.complete = true;
    else if (coverage == "partial" && !valid) result.complete = false;
    else throw std::runtime_error("Inconsistent identity coverage");
  }

  std::set<std::string> uuids;
  std::map<std::wstring, std::string, PathLess> path_owners(path_less);
  // Validate every row and all executable ownership before observing any row.
  // Otherwise a later malformed or ambiguous row could bless earlier positives.
  for (const auto &row : data.at("games")) {
    binding item;
    item.uuid = row.at("appUUID").get<std::string>();
    const auto key = uuid_key(item.uuid);
    if (key.empty() || !uuids.insert(key).second)
      throw std::runtime_error("Ambiguous game UUID");
    item.origin = row.value("origin", std::string("unknown"));
    item.app_type = row.value("appType", std::string("unknown"));
    if ((item.origin != "manual" && item.origin != "steam" && item.origin != "unknown") ||
        item.app_type.empty() || item.app_type.size() > 32 ||
        item.app_type.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != std::string::npos)
      throw std::runtime_error("Invalid catalog provenance");
    const auto &paths = row.at("executables");
    if (!paths.is_array() || paths.empty() || paths.size() > 32)
      throw std::runtime_error("Invalid process paths");
    for (const auto &value : paths) {
      const auto text = value.get<std::string>();
      if (text.empty() || text.size() > 32768 ||
          std::any_of(text.begin(), text.end(), [](unsigned char c) { return c < 32 || c == 127; }))
        throw std::runtime_error("Invalid process path");
      auto path = decode_path(text);
      if (path.empty()) throw std::runtime_error("Non-absolute process identity");
      const auto [owner, inserted] = path_owners.emplace(path, key);
      if (!inserted && owner->second != key)
        throw std::runtime_error("Ambiguous executable assignment");
      if (inserted) item.paths.push_back(std::move(path));
    }
    result.games.push_back(std::move(item));
  }
  return result;
}

template<class Identity> struct game {
  std::string uuid, name, origin, app_type;
  std::vector<Identity> processes;
};
template<class Identity> struct result {
  bool valid = false, complete = false;
  std::vector<game<Identity>> games;
  std::string signature;
};

// Observe is the OS boundary. An unknown observation discards its WHOLE game,
// including any processes found before the failure. Other verified games can
// still be offered as exact close targets; absence in a partial result is never
// evidence that a game stopped. Partial-empty remains invalid for old consumers.
template<class Identity, class Observe>
result<Identity> collect(const catalog &source,
                         const std::map<std::string, std::string> &names,
                         Observe observe) {
  result<Identity> next;
  next.complete = source.complete;
  std::map<std::pair<std::uint64_t, std::uint64_t>, std::string> process_owners;
  for (const auto &row : source.games) {
    auto current = observe(row.paths);
    for (const auto &id : current.games) {
      const auto identity = std::make_pair(std::uint64_t(id.pid), std::uint64_t(id.created));
      const auto [prior, inserted] = process_owners.emplace(identity, row.uuid);
      if (!inserted && prior->second != row.uuid)
        throw std::runtime_error("Ambiguous process assignment");
    }
    if (!current.valid) {
      next.complete = false;
      next.signature += "unknown:" + row.uuid + ";";
      continue;
    }
    for (const auto &id : current.games)
      next.signature += row.uuid + ":" + std::to_string(id.pid) + ":" + std::to_string(id.created) + ";";
    if (!current.games.empty()) {
      const auto name = names.find(row.uuid);
      next.games.push_back({row.uuid, name == names.end() ? "Game" : name->second,
                            row.origin, row.app_type, std::move(current.games)});
    }
  }
  next.valid = next.complete || !next.games.empty();
  next.signature += source.complete ? "catalog:complete;" : "catalog:partial;";
  next.signature += next.complete ? "observation:complete;" : "observation:partial;";
  return next;
}
}
