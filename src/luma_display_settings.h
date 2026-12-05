#pragma once
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>

namespace luma::display_settings {
// Preserve unrelated values and comments. Reject ambiguous duplicate keys.
inline std::string rewrite(const std::string &before, bool virtual_screen, bool keep_physical) {
  std::map<std::string,std::string> values {
    {"headless_mode",virtual_screen ? "enabled" : "disabled"},
    {"dd_configuration_option",virtual_screen ? (keep_physical ? "ensure_primary" : "ensure_only_display") : "disabled"}
  };
  std::map<std::string,int> seen;
  std::istringstream input(before); std::ostringstream output; std::string line;
  while (std::getline(input,line)) {
    auto equal=line.find('=');
    if (equal!=std::string::npos) {
      auto key=line.substr(0,equal);auto begin=key.find_first_not_of(" \t\r");auto end=key.find_last_not_of(" \t\r");
      key=begin==std::string::npos ? "" : key.substr(begin,end-begin+1);
      if (auto value=values.find(key);value!=values.end()) {
        if (++seen[key]>1) throw std::runtime_error("Ambiguous display configuration");
        auto comment=line.find('#',equal+1);
        output<<key<<" = "<<value->second;
        if(comment!=std::string::npos)output<<" "<<line.substr(comment);
        output<<"\n";continue;
      }
    }
    output<<line<<"\n";
  }
  for(const auto &[key,value]:values)if(!seen[key])output<<key<<" = "<<value<<"\n";
  return output.str();
}
}
