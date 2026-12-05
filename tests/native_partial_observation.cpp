#include <cassert>
#include <iostream>
#include <sstream>
#include "src/luma_runtime_observation.h"
#include "src/luma_start_journal.h"
using nlohmann::json;
namespace policy = luma::runtime_observation;
struct identity { unsigned long long pid, created; std::wstring executable; };
struct observation { std::vector<identity> games; bool valid = true; };
static unsigned checks = 0;
static void check(bool okay) { ++checks; if (!okay) throw std::runtime_error("partial observation regression"); }
static const std::string enshrouded = "11111111-1111-1111-1111-111111111111";
static const std::string fc26 = "22222222-2222-2222-2222-222222222222";
static json row(const std::string &uuid, const std::string &path) {
  return {{"appUUID", uuid}, {"origin", "steam"}, {"appType", "game"}, {"executables", json::array({path})}};
}
static json manifest(bool complete, json rows) {
  return {{"version", 1}, {"valid", complete}, {"identityCoverage", complete ? "complete" : "partial"}, {"games", rows}};
}
// Only OS path decoding/comparison and process enumeration are replaced. All
// manifest admission, row validation, completeness and aggregation are production.
static auto parse(const json &data) {
  return policy::parse_catalog(data, luma::start_intent::lower_uuid,
    [](std::string text) {
      std::replace(text.begin(), text.end(), '/', '\\');
      if (text.size() < 4 || text[1] != ':' || text[2] != '\\') return std::wstring{};
      return std::wstring(text.begin(), text.end());
    }, [](std::wstring a, std::wstring b) {
      for (auto &c : a) if (c >= L'A' && c <= L'Z') c += L'a' - L'A';
      for (auto &c : b) if (c >= L'A' && c <= L'Z') c += L'a' - L'A';
      return a < b;
    });
}
static void rejects(const json &data) {
  bool rejected = false; try { (void)parse(data); } catch (const std::exception &) { rejected = true; }
  check(rejected);
}
int main() {
  const auto known = row(enshrouded, "C:\\Games\\enshrouded.exe");
  const auto unknown = row(fc26, "C:\\Games\\FC26.exe");
  const std::map<std::string, std::string> names{{enshrouded, "Enshrouded"}, {fc26, "EA FC26"}};
  const auto running = [](const auto &paths) { return observation{{{10, 100, paths.front()}}, true}; };
  const auto absent = [](const auto &) { return observation{{}, true}; };
  const auto both = manifest(true, json::array({known, unknown}));

  // Unresolved FC26 is omitted by the writer, with explicit partial coverage.
  const auto partial = manifest(false, json::array({known}));
  const auto positive = policy::collect<identity>(parse(partial), names, running);
  check(positive.valid && !positive.complete && positive.games.size() == 1 && positive.games[0].uuid == enshrouded);
  check(positive.games[0].name == "Enshrouded" && positive.games[0].processes[0].pid == 10);
  const auto partial_empty = policy::collect<identity>(parse(partial), names, absent);
  check(!partial_empty.valid && !partial_empty.complete && partial_empty.games.empty());
  check(!policy::collect<identity>(parse(manifest(false, json::array())), names, absent).valid);
  const auto complete_empty = policy::collect<identity>(parse(manifest(true, json::array())), names, absent);
  check(complete_empty.valid && complete_empty.complete && complete_empty.games.empty());
  const auto complete = policy::collect<identity>(parse(manifest(true, json::array({known}))), names, running);
  check(complete.valid && complete.complete && complete.signature != positive.signature);

  // A denied/incomplete FC26 probe cannot suppress Enshrouded, or contribute
  // even its known PID to a close target when another FC26 process was unknown.
  const auto denied = [&](const auto &paths) {
    return paths.front().find(L"FC26") != std::wstring::npos
      ? observation{{{20, 200, paths.front()}}, false} : running(paths);
  };
  const auto one_denied = policy::collect<identity>(parse(both), names, denied);
  check(one_denied.valid && !one_denied.complete && one_denied.games.size() == 1 && one_denied.games[0].uuid == enshrouded);
  check(one_denied.games[0].processes.size() == 1 && one_denied.games[0].processes[0].pid == 10);
  const auto all_denied = policy::collect<identity>(parse(both), names, [](const auto &) { return observation{{}, false}; });
  check(!all_denied.valid && all_denied.games.empty());
  const auto known_absent = policy::collect<identity>(parse(both), names, [&](const auto &paths) {
    return paths.front().find(L"FC26") != std::wstring::npos ? observation{{}, false} : absent(paths);
  });
  check(!known_absent.valid && known_absent.games.empty());
  const auto partial_one_denied = policy::collect<identity>(parse(manifest(false, both["games"])), names, denied);
  check(partial_one_denied.valid && partial_one_denied.signature != one_denied.signature);

  // Unknown coverage must not be mistaken for explicitly admitted partial data.
  auto changed = partial; changed.erase("identityCoverage"); rejects(changed);
  changed = partial; changed["identityCoverage"] = nullptr; rejects(changed);
  changed = partial; changed["identityCoverage"] = "complete"; rejects(changed);
  changed = partial; changed["valid"] = true; rejects(changed);
  changed = partial; changed["identityCoverage"] = "truncated"; rejects(changed);
  changed = partial; changed["valid"] = "false"; rejects(changed);
  changed = partial; changed["version"] = 2; rejects(changed);
  changed = manifest(true, json::array({known})); changed.erase("identityCoverage"); check(parse(changed).complete);

  // Every row is validated, including rows that would not be running.
  changed = both; changed["games"][1]["origin"] = "unsupported"; rejects(changed);
  changed = both; changed["games"][1]["appType"] = "bad type"; rejects(changed);
  changed = both; changed["games"][1]["appUUID"] = "invalid"; rejects(changed);
  changed = both; changed["games"][1]["appUUID"] = enshrouded; rejects(changed);
  changed = both; changed["games"][1]["executables"] = json::array(); rejects(changed);
  changed = both; changed["games"][1]["executables"] = json::array({"relative.exe"}); rejects(changed);
  changed = both; changed["games"][1]["executables"] = json::array({"c:/games/ENSHROUDED.exe"}); rejects(changed);
  changed = both; changed["games"][1]["executables"] = json::array({std::string("C:\\Games\\bad\n.exe")}); rejects(changed);
  changed = both; changed["games"][1]["executables"] = json::array({42}); rejects(changed);
  changed = partial; changed["games"] = json::array(); for (int i = 0; i < 513; ++i) changed["games"].push_back(known); rejects(changed);

  // The production reader rejects truncation and duplicate keys before the
  // explicit partial marker can confer observation authority.
  for (const auto &text : {
      std::string("{\"version\":1,\"valid\":false,\"identityCoverage\":\"partial\",\"games\":["),
      std::string("{\"version\":1,\"valid\":false,\"valid\":true,\"games\":[]}"),
      std::string("{\"games\":[{\"appUUID\":\"one\",\"appUUID\":\"two\"}]}")}) {
    std::istringstream input(text); bool failed = false;
    try { (void)policy::read_catalog(input); } catch (const std::exception &) { failed = true; }
    check(failed);
  }
  std::istringstream input(partial.dump()); check(policy::read_catalog(input) == partial);
  unsigned observed = 0;
  changed = both; changed["games"][1]["origin"] = "malformed";
  try { (void)policy::collect<identity>(parse(changed), names, [&](const auto &paths) { ++observed; return running(paths); }); }
  catch (const std::exception &) { }
  check(observed == 0);

  bool ambiguous = false;
  try { (void)policy::collect<identity>(parse(both), names, running); }
  catch (const std::exception &) { ambiguous = true; }
  check(ambiguous); // distinct paths cannot claim the same PID/creation identity

  const auto successor = policy::collect<identity>(parse(partial), names, [](const auto &paths) {
    return observation{{{10, 101, paths.front()}}, true};
  });
  check(successor.signature != positive.signature); // PID reuse changes revision
  check(one_denied.signature != complete.signature); // observation coverage changes revision
  std::cout << "PASS " << checks << " production native partial-observation checks\n";
}
