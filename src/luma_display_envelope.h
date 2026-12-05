#pragma once
#include <nlohmann/json.hpp>
#include "luma_display_reboot.h"
#include <optional>
#include <string>
#include <set>
#include <vector>
namespace luma::display_envelope {
using json=nlohmann::json;
inline bool hex(const std::string&value,std::size_t size){return value.size()==size&&value.find_first_not_of("0123456789abcdefABCDEF")==std::string::npos;}
inline bool accepted(const json&lease){try{
 return lease.is_object()&&lease.at("version")==1&&hex(lease.at("token").get<std::string>(),32)&&
  lease.at("physicalReturnDisposition")=="userAcceptedCurrentLayout"&&lease.at("acceptedScopeVersion")==1&&
  hex(lease.at("acceptedSnapshot").get<std::string>(),64)&&hex(lease.at("acceptedLeaseSHA256").get<std::string>(),64)&&
  lease.at("acceptedRootVolume").is_number_unsigned()&&lease.at("acceptedRootVolume").get<std::uint64_t>()<=0xffffffffULL&&
  lease.at("acceptedRootHigh").is_number_unsigned()&&lease.at("acceptedRootHigh").get<std::uint64_t>()<=0xffffffffULL&&
  lease.at("acceptedRootLow").is_number_unsigned()&&lease.at("acceptedRootLow").get<std::uint64_t>()<=0xffffffffULL&&
  lease.at("acceptedSession").is_number_unsigned()&&lease.at("acceptedSession").get<std::uint64_t>()<=0xffffffffULL&&
  lease.at("acceptedProofPID").is_number_unsigned()&&lease.at("acceptedProofPID").get<std::uint64_t>()>0&&lease.at("acceptedProofPID").get<std::uint64_t>()<=0xffffffffULL&&
  lease.at("acceptedProofStart").is_number_unsigned()&&lease.at("acceptedProofStart").get<std::uint64_t>()>0&&
  lease.at("acceptedSID").is_string()&&lease.at("acceptedSID").get<std::string>().compare(0,4,"S-1-")==0;
 }catch(...){return false;}}
// The caller must already prove operator authority, unchanged topology and
// native owner quiescence under the existing token and admission gates.
inline std::optional<json> accept_current(const json&lease,const std::string&token,const std::string&snapshot,const json&scope){try{
 if(!lease.is_object()||!hex(token,32)||!hex(snapshot,64)||lease.at("token")!=token)return std::nullopt;
 auto previous=lease.value("physicalReturnDisposition",std::string{});
 if(!previous.empty()){
  if(!accepted(lease)||lease.value("acceptedSnapshot",std::string{})!=snapshot)return std::nullopt;
 }
 auto out=lease;out["physicalReturnDisposition"]="userAcceptedCurrentLayout";out["acceptedSnapshot"]=snapshot;
 for(const auto*field:{"acceptedScopeVersion","acceptedLeaseSHA256","acceptedSID","acceptedSession","acceptedProofPID","acceptedProofStart","acceptedRootVolume","acceptedRootHigh","acceptedRootLow"})out[field]=scope.at(field);
 if(!accepted(out)||out.dump().size()>262144)return std::nullopt;
 return out;
 }catch(...){return std::nullopt;}}
// This typed disposition closes only an absent previous-boot resource debt.
// Preserve the accepted physical decision, original GUID and all retained audit.
inline std::optional<json> retire_absent_resource(const json&lease,display_reboot::resource_evidence proof){try{
 if(!accepted(lease)||!display_reboot::resource_expired(proof)||lease.at("start").get<std::uint64_t>()!=proof.owner_start)return std::nullopt;
 if(lease.value("bound",false)&&lease.at("guid").get<std::vector<unsigned char>>().size()!=16)return std::nullopt;
 auto out=lease;out["bound"]=false;
 if(out.contains("dpi")){out["dpi"]["dirty"]=false;out["dpi"]["result"]="retired_previous_boot_virtual_target";}
 out["ownedResourceDisposition"]="retired_previous_boot_target_absent";
 out["resourceRetiredBootRecord"]=proof.now.record;out["resourceRetiredBootTime"]=proof.now.time;
 return out;
 }catch(...){return std::nullopt;}}
// The one guardian-owned lease remains the only authority. Carry an unresolved
// old obligation inside it; do not turn acceptance into a restore/delete proof.
inline std::optional<json> successor(const json&prior,const json&next){try{
 if(!accepted(prior)||!next.is_object())return std::nullopt;
 const auto oldToken=prior.at("token").get<std::string>(),nextToken=next.at("token").get<std::string>();
 if(oldToken.empty()||nextToken.empty()||oldToken==nextToken)return std::nullopt;
 auto carried=prior.value("retainedDisplayObligations",json::array());
 if(!carried.is_array()||carried.size()>=8)return std::nullopt;
 std::set<std::string> seen;
 for(const auto&entry:carried){const auto id=entry.at("token").get<std::string>();if(!accepted(entry)||id.empty()||id==oldToken||id==nextToken||!seen.insert(id).second)return std::nullopt;}
 auto retained=prior;retained.erase("retainedDisplayObligations");carried.push_back(std::move(retained));
 auto out=next;out["retainedDisplayObligations"]=std::move(carried);
 if(out.dump().size()>262144)return std::nullopt;return out;
 }catch(...){return std::nullopt;}}
// Retained obligations never authorize an operation on their old driver GUID.
// The caller holds the current lease's operation gate through allocation/bind.
inline bool separate_guid(const json&active,const std::vector<unsigned char>&candidate){try{
 if(candidate.size()!=16)return false;
 auto carried=active.value("retainedDisplayObligations",json::array());if(!carried.is_array()||carried.size()>8)return false;
 for(const auto&old:carried){
  if(!accepted(old))return false;
  if(!old.value("bound",false)){if(old.contains("dpi")&&old.at("dpi").value("dirty",false))return false;continue;}
  auto guid=old.at("guid").get<std::vector<unsigned char>>();if(guid.size()!=16||guid==candidate)return false;
 }
 return true;
 }catch(...){return false;}}
// Null inner value means the active lease can be removed; a retained terminal
// value must replace it atomically. Null outer value is an ownership failure.
inline std::optional<std::optional<json>> finish(const json&active,const std::string&token){try{
 if(!active.is_object()||token.empty()||active.at("token")!=token)return std::nullopt;
 auto carried=active.value("retainedDisplayObligations",json::array());
 if(!carried.is_array()||carried.size()>8)return std::nullopt;
 if(carried.empty())return std::optional<std::optional<json>>(std::in_place,std::nullopt);
 std::set<std::string> seen;
 for(const auto&entry:carried){const auto id=entry.at("token").get<std::string>();if(!accepted(entry)||id.empty()||id==token||!seen.insert(id).second)return std::nullopt;}
 auto old=carried.back();carried.erase(carried.size()-1);if(!carried.empty())old["retainedDisplayObligations"]=std::move(carried);
 return std::optional<std::optional<json>>(std::in_place,std::move(old));
 }catch(...){return std::nullopt;}}
}
