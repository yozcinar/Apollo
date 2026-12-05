#pragma once
#define LUMA_EXISTING_WIRE_PARSER 1
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <nlohmann/json.hpp>
#include "luma_start_http.h"
#include "luma_start_journal.h"
namespace luma::stream_intent {
inline nlohmann::json unique_object(const std::string&raw){
 if(raw.size()<2||raw.size()>4096)throw std::invalid_argument("Invalid request size");
 std::vector<std::set<std::string>> keys;bool valid=true;
 auto callback=[&](int depth,nlohmann::json::parse_event_t event,nlohmann::json&v){if(depth>8){valid=false;return false;}if(event==nlohmann::json::parse_event_t::object_start)keys.emplace_back();else if(event==nlohmann::json::parse_event_t::key){if(keys.empty()||!keys.back().insert(v.get<std::string>()).second)valid=false;}else if(event==nlohmann::json::parse_event_t::object_end){if(keys.empty())valid=false;else keys.pop_back();}return valid;};
 auto value=nlohmann::json::parse(raw,callback);if(!valid||!value.is_object())throw std::invalid_argument("Duplicate or invalid object");return value;
}
inline std::string mode(std::string value) {
 if(value=="fast"||value=="sharp"||value=="balanced")return value;
 if(value=="custom"||value.empty())return "balanced";
 throw std::invalid_argument("Invalid stream mode");
}
inline bool capture_user_dpi(bool applied,bool streaming,bool captured){return applied&&streaming&&!captured;}
inline int tier(const std::string& value){return value=="fast"?0:value=="sharp"?2:1;}
inline int nearest_dpi(int pixel_width,std::uint64_t milli_points,int minimum,int maximum) {
 constexpr int steps[]={100,125,150,175,200,225,250,300,350,400,450,500};
 if(pixel_width<640||pixel_width>16384||milli_points<320000||milli_points>16384000||minimum>maximum)return 0;
 const double desired=100000.0*pixel_width/milli_points;int selected=0;double distance=1e20;
 for(int i=0;i<12;i++){if(i<minimum||i>maximum)continue;const double d=std::abs(steps[i]-desired);if(d<distance){selected=steps[i];distance=d;}}
 return selected;
}
inline nlohmann::json parse(const std::string&raw,const std::string&action) {
 if(raw.size()>4096)throw std::invalid_argument("Oversized V2 request");
 // First parse rejects duplicate keys and unsupported scalar types, exactly as
 // V1, without changing the V1 key whitelist or version semantics.
 std::vector<std::set<std::string>> keys;bool valid=true;
 auto callback=[&](int depth,nlohmann::json::parse_event_t event,nlohmann::json&v){
  if(depth>8){valid=false;return false;}
  if(event==nlohmann::json::parse_event_t::object_start)keys.emplace_back();
  else if(event==nlohmann::json::parse_event_t::key){if(keys.empty()||!keys.back().insert(v.get<std::string>()).second)valid=false;}
  else if(event==nlohmann::json::parse_event_t::object_end){if(keys.empty())valid=false;else keys.pop_back();}
  else if(event==nlohmann::json::parse_event_t::value&&(v.is_boolean()||v.is_null()||v.is_number_float()))valid=false;
  return valid;
 };
 auto data=nlohmann::json::parse(raw,callback);if(!valid||!data.is_object()||data.value("schemaVersion",0)!=2)throw std::invalid_argument("Invalid V2 request");
 auto legacy=data;legacy["schemaVersion"]=1u;
 nlohmann::json options={{"streamMode","balanced"}};
 if(action=="begin") {
  if(data.contains("streamMode")){options["streamMode"]=mode(data.at("streamMode").get<std::string>());legacy.erase("streamMode");}
  if(data.contains("displayContext")) {
   const auto&d=data.at("displayContext");
   if(!d.is_object()||d.size()!=4||!d.contains("visibleWidthMilliPoints")||!d.contains("macScreenID")||!d.contains("pixelWidth")||!d.contains("pixelHeight"))throw std::invalid_argument("Invalid display context");
   const auto screen=d.at("macScreenID").get<std::string>();
   if(screen.empty()||screen.size()>64||screen.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.:")!=std::string::npos)throw std::invalid_argument("Invalid screen ID");
   for(const auto*field:{"visibleWidthMilliPoints","pixelWidth","pixelHeight"})if(!d.at(field).is_number_unsigned())throw std::invalid_argument("Invalid display dimensions");
   const auto points=d.at("visibleWidthMilliPoints").get<std::uint64_t>(),w=d.at("pixelWidth").get<std::uint64_t>(),h=d.at("pixelHeight").get<std::uint64_t>();
   if(points<320000||points>16384000||w<640||w>16384||h<480||h>16384)throw std::invalid_argument("Display context out of bounds");
   options["displayContext"]=d;legacy.erase("displayContext");
  }
 }
 (void)start_http::parse_request(legacy.dump(),action);
 if(action=="begin")data["normalizedOptions"]=options.dump();
 return data;
}
struct unsupported_existing : std::invalid_argument { using std::invalid_argument::invalid_argument; };
inline nlohmann::json parse_existing(const std::string &raw) {
 auto data=unique_object(raw);
 if(!data.contains("evidenceMode")||!data.at("evidenceMode").is_string())throw std::invalid_argument("Missing evidence mode");
 const auto evidence=data.at("evidenceMode").get<std::string>();
 if(evidence!="freshObservation"&&evidence!="closeBound")throw unsupported_existing("Unsupported evidence mode");
 std::set<std::string> fields{"schemaVersion","engineCertificateFingerprint","operationID","expectedStartRevision","evidenceMode","appID","gameUUID","bootID","observationEpoch","expectedRevision","hostCreationTime"};
 if(evidence=="closeBound"){fields.insert("closeOperationID");fields.insert("sessionID");}
 for(const auto *optional:{"streamMode","displayContext"})if(data.contains(optional))fields.insert(optional);
 if(data.size()!=fields.size())throw std::invalid_argument("Unexpected existing-only field");
 for(const auto &field:fields)if(!data.contains(field))throw std::invalid_argument("Missing existing-only field");
 if(!data.at("schemaVersion").is_number_unsigned()||data.at("schemaVersion")!=2||
    !data.at("expectedStartRevision").is_number_unsigned()||data.at("expectedStartRevision").get<std::uint64_t>()>2147483647||
    !data.at("expectedRevision").is_number_unsigned() || !data.at("hostCreationTime").is_number_unsigned() ||
    data.at("hostCreationTime").get<std::uint64_t>()==0)throw std::invalid_argument("Invalid existing-only revision or Host lifetime");
 const auto fingerprint=data.at("engineCertificateFingerprint").get<std::string>();
 const auto operation=data.at("operationID").get<std::string>();
 const auto app=data.at("appID").get<std::string>();
 const auto game=start_intent::lower_uuid(data.at("gameUUID").get<std::string>());
 const auto boot=data.at("bootID").get<std::string>();const auto epoch=data.at("observationEpoch").get<std::string>();
 if(fingerprint.size()!=64||fingerprint.find_first_not_of("0123456789abcdef")!=std::string::npos||
    !start_intent::canonical_uuid(operation)||!start_intent::positive_app(app)||game.empty()||
    !start_intent::canonical_uuid(boot)||!start_intent::canonical_uuid(epoch))throw std::invalid_argument("Invalid existing-only identity");
 data["gameUUID"]=game;
 if(evidence=="closeBound") {
  const auto close=data.at("closeOperationID").get<std::string>();
  const auto session=start_intent::lower_uuid(data.at("sessionID").get<std::string>());
  if(!start_intent::canonical_uuid(close)||session.empty())throw std::invalid_argument("Invalid close-bound identity");
  data["sessionID"]=session;
 }
 // Reuse the established stream-option validation without converting this
 // intent to Play or publishing a Play operation.
 nlohmann::json options={{"schemaVersion",2},{"engineCertificateFingerprint",fingerprint},{"operationID",operation},
   {"expectedStartRevision",data.at("expectedStartRevision")},{"kind","play"},{"appID",app},{"expectedSessionID",""},{"expectedAppUUID",""}};
 if(data.contains("streamMode"))options["streamMode"]=data.at("streamMode");
 if(data.contains("displayContext"))options["displayContext"]=data.at("displayContext");
 data["normalizedOptions"]=parse(options.dump(),"begin").at("normalizedOptions");
 return data;
}
inline std::string software_preset(int tier){return tier==0?"ultrafast":tier==2?"fast":"veryfast";}
inline int nvenc_preset(int tier){return tier==0?1:tier==2?5:3;}
inline int svt_preset(int tier){return tier==0?13:tier==2?8:10;}
inline int qsv_preset(int tier){return tier==0?7:tier==2?1:4;}
inline std::string amd_preset(int tier){return tier==0?"speed":tier==2?"quality":"balanced";}
}
