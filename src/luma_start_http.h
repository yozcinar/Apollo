#pragma once
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>
#include <nlohmann/json.hpp>
namespace luma::start_http {
struct reply { int status; std::string body; };
inline reply prestate_failure(std::string_view code) {
 int status=503;
 if(code=="invalid")status=400;
 else if(code=="unauthorized")status=403;
 else if(code=="unsupported")status=501;
 else if(code=="identityChanged")status=409;
 else if(code=="limit")status=429;
 else if(code!="ioFailure"&&code!="nativeUnavailable")code="ioFailure";
 return {status,nlohmann::json{{"errorCode",code}}.dump()};
}
inline reply response_for(const nlohmann::json &value) {
 if(value.is_object()&&value.size()==1&&value.contains("errorCode"))
  return prestate_failure(value.at("errorCode").is_string()?value.at("errorCode").get<std::string>():"ioFailure");
 return {200,value.dump()}; // A known rejected business outcome is still StartState.
}
inline bool media_type_matches(std::string actual,std::string expected) {
 actual=actual.substr(0,actual.find(';'));
 const auto normalize=[](std::string value){
  const auto whitespace=[](unsigned char c){return std::isspace(c)!=0;};
  value.erase(value.begin(),std::find_if_not(value.begin(),value.end(),whitespace));
  value.erase(std::find_if_not(value.rbegin(),value.rend(),whitespace).base(),value.end());
  std::transform(value.begin(),value.end(),value.begin(),[](unsigned char c){return char(std::tolower(c));});
  return value;
 };
 return normalize(std::move(actual))==normalize(std::move(expected));
}
// The existing native salted digest callback is preserved. This helper only
// centralizes the existing empty/expiry/digest equality checks for real callers.
template<class Digest>
bool cookie_valid(const std::string &expected,std::string_view presented,bool expired,Digest digest) {
 return !expected.empty()&&!presented.empty()&&!expired&&digest(presented)==expected;
}
inline nlohmann::json parse_request(const std::string &raw,const std::string &action) {
 if(raw.size()<2||raw.size()>4096)throw std::invalid_argument("Invalid start request");
 std::vector<std::set<std::string>> keys;bool valid=true;
 const auto callback=[&](int depth,nlohmann::json::parse_event_t event,nlohmann::json &value){
  if(depth>8){valid=false;return false;}
  if(event==nlohmann::json::parse_event_t::object_start)keys.emplace_back();
  else if(event==nlohmann::json::parse_event_t::key){if(keys.empty()||!keys.back().insert(value.get<std::string>()).second)valid=false;}
  else if(event==nlohmann::json::parse_event_t::object_end){if(keys.empty())valid=false;else keys.pop_back();}
  else if(event==nlohmann::json::parse_event_t::value&&(value.is_null()||value.is_number_float()||value.is_boolean()))valid=false;
  return valid;
 };
 const auto data=nlohmann::json::parse(raw,callback);
 if(!valid||!data.is_object())throw std::invalid_argument("Invalid start request");
 std::set<std::string> expected{"schemaVersion","engineCertificateFingerprint","operationID"};
 if(action!="state")expected.insert("expectedStartRevision");
 if(action=="begin")for(const auto* field:{"kind","appID","expectedSessionID","expectedAppUUID"})expected.insert(field);
 if(data.size()!=expected.size())throw std::invalid_argument("Invalid start request");
 for(const auto &field:expected)if(!data.contains(field))throw std::invalid_argument("Invalid start request");
 if(!data.at("schemaVersion").is_number_unsigned()||data.at("schemaVersion")!=1)throw std::invalid_argument("Invalid start request");
 if(action!="state"&&(!data.at("expectedStartRevision").is_number_unsigned()||data.at("expectedStartRevision").get<std::uint64_t>()>2147483647))throw std::invalid_argument("Invalid start request");
 for(const auto &field:expected)if(field!="schemaVersion"&&field!="expectedStartRevision"&&(!data.at(field).is_string()||data.at(field).get_ref<const std::string&>().size()>64))throw std::invalid_argument("Invalid start request");
 return data;
}
}
