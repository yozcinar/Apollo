#pragma once
#include "luma_leave_policy.h"
#include "luma_stream_intent_v2.h"
#include "luma_start_journal.h"
#include <set>

namespace luma::leave_v2 {
using json=nlohmann::json;
struct parsed_request {intent scope;std::string fingerprint;};
inline parsed_request parse_request(const std::string& raw){
  const auto data=stream_intent::unique_object(raw);
  const std::set<std::string> keys{"schemaVersion","engineCertificateFingerprint","operationID","sessionID","appUUID","displayLeaseID"};
  if(data.size()!=keys.size())throw std::invalid_argument("Invalid leave fields");
  for(const auto& key:keys)if(!data.contains(key))throw std::invalid_argument("Missing leave field");
  if(!data.at("schemaVersion").is_number_integer()||data.at("schemaVersion")!=2)throw std::invalid_argument("Invalid leave version");
  parsed_request parsed{{data.at("operationID").get<std::string>(),data.at("sessionID").get<std::string>(),data.at("appUUID").get<std::string>(),data.at("displayLeaseID").get<std::string>(),""},data.at("engineCertificateFingerprint").get<std::string>()};
  const auto& scope=parsed.scope;
  if(!start_intent::canonical_uuid(scope.operation)||!start_intent::native_uuid(scope.session)||!start_intent::native_uuid(scope.app)||
     scope.lease.size()!=32||scope.lease.find_first_not_of("0123456789abcdef")!=std::string::npos||
     parsed.fingerprint.size()!=64||parsed.fingerprint.find_first_not_of("0123456789abcdef")!=std::string::npos)
    throw std::invalid_argument("Invalid leave scope");
  return parsed;
}
inline json reply(const intent& request,const result& value){
  if(!value.error.empty())return {{"schemaVersion",2},{"errorCode",value.error}};
  return {{"schemaVersion",2},{"operationID",request.operation},{"sessionID",request.session},
    {"appUUID",request.app},{"displayLeaseID",request.lease},{"outcome",value.outcome},
    {"streamStopped",value.stream_stopped},{"displayRestored",value.display_restored}};
}
} // namespace luma::leave_v2
