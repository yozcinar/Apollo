#include <cassert>
#include <iostream>
#include <future>
#include <atomic>
#include "src/luma_close_order.h"
#include "src/luma_controller_policy.h"
#include "src/luma_observation_policy.h"
#include "src/luma_close_store.h"
#include "src/luma_stream_intent_v2.h"
#include "src/luma_start_journal.h"
using nlohmann::json;
int main(){
 const std::string owner="11111111-1111-1111-1111-111111111111",operation="22222222-2222-2222-2222-222222222222";
 json begin={{"schemaVersion",2u},{"engineCertificateFingerprint",std::string(64,'a')},{"operationID",operation},{"expectedStartRevision",0u},{"kind","play"},{"appID","100"},{"expectedSessionID",""},{"expectedAppUUID",""}};
 auto parsed=luma::stream_intent::parse(begin.dump(),"begin");assert(json::parse(parsed.at("normalizedOptions").get<std::string>()).at("streamMode")=="balanced");
 begin["streamMode"]="custom";assert(luma::stream_intent::parse(begin.dump(),"begin").at("normalizedOptions")==parsed.at("normalizedOptions"));
 begin["streamMode"]="fast";assert(json::parse(luma::stream_intent::parse(begin.dump(),"begin").at("normalizedOptions").get<std::string>()).at("streamMode")=="fast");
 bool rejected=false;try{luma::start_http::parse_request(begin.dump(),"begin");}catch(...){rejected=true;}assert(rejected);
 auto invalid=begin;invalid["schemaVersion"]=1u;rejected=false;try{luma::stream_intent::parse(invalid.dump(),"begin");}catch(...){rejected=true;}assert(rejected);
 begin["displayContext"]={{"visibleWidthMilliPoints",1512000u},{"macScreenID","screen-1"},{"pixelWidth",2560u},{"pixelHeight",1664u}};
 assert(luma::stream_intent::parse(begin.dump(),"begin").contains("normalizedOptions"));
 invalid=begin;invalid["displayContext"]["visibleWidthMilliPoints"]=1512.0;rejected=false;try{luma::stream_intent::parse(invalid.dump(),"begin");}catch(...){rejected=true;}assert(rejected);
 invalid=begin;invalid["extra"]=1;rejected=false;try{luma::stream_intent::parse(invalid.dump(),"begin");}catch(...){rejected=true;}assert(rejected);
 assert(luma::stream_intent::nearest_dpi(2560,1512000,0,11)==175);
 assert(luma::stream_intent::nearest_dpi(2560,1512000,0,2)==150);
 assert(luma::stream_intent::nearest_dpi(2560,0,0,11)==0);
 assert(luma::stream_intent::nvenc_preset(0)==1&&luma::stream_intent::nvenc_preset(1)==3&&luma::stream_intent::nvenc_preset(2)==5);
 assert(luma::stream_intent::qsv_preset(0)==7&&luma::stream_intent::qsv_preset(1)==4&&luma::stream_intent::qsv_preset(2)==1);
 assert(luma::stream_intent::amd_preset(0)=="speed"&&luma::stream_intent::amd_preset(2)=="quality");
 assert(luma::stream_intent::software_preset(0)=="ultrafast"&&luma::stream_intent::software_preset(2)=="fast");
 std::string persisted;
 luma::start_intent::journal journal("33333333-3333-3333-3333-333333333333",[&](const auto&bytes){persisted=bytes;return true;});assert(journal.load(""));
 luma::start_intent::request q{owner,operation,0,"play","100","",""};q.stream_options="{\"streamMode\":\"balanced\"}";
 assert(journal.begin(q).outcome=="accepted");
 assert(journal.begin(q).outcome=="noChange");
 q.stream_options="{\"streamMode\":\"fast\"}";assert(journal.begin(q).error=="operationChanged");
 assert(persisted.rfind("LUMA-START-2\n",0)==0);
 luma::start_intent::journal reloaded("44444444-4444-4444-4444-444444444444",[](const auto&){return true;});assert(reloaded.load(persisted));
 assert(reloaded.intent(owner,operation)->stream_options=="{\"streamMode\":\"balanced\"}");
 assert(std::string(luma::controller_policy::reason(true,true,true))=="ready");
 assert(std::string(luma::controller_policy::reason(false,true,true))=="configDisabled");
 assert(std::string(luma::controller_policy::reason(true,false,false))=="inputUnavailable");
 assert(std::string(luma::controller_policy::reason(true,true,false))=="driverUnavailable");
 assert(luma::close_order::same_scope("s","o","l","s","o","l"));
 assert(!luma::close_order::same_scope("s","o","l","s","o","successor"));
 assert(!luma::close_order::same_scope("s","o","l","changed","o","l"));
 assert(!luma::close_order::same_scope("s","o","l","s","foreign","l"));
 bool closed=false;assert(!luma::close_order::run([]{return false;},[&]{closed=true;}));assert(!closed);
 std::atomic<bool> restored=false;std::promise<void> entered,release;auto wait=release.get_future();
 auto blocked=std::async(std::launch::async,[&]{return luma::close_order::run([&]{restored=true;return true;},[&]{assert(restored.load());entered.set_value();wait.wait();});});
 entered.get_future().wait();assert(restored.load());assert(blocked.wait_for(std::chrono::milliseconds(10))==std::future_status::timeout);release.set_value();assert(blocked.get());
 assert(luma::close_order::same_snapshot("epoch","epoch",7,7,true));
 assert(!luma::close_order::same_snapshot("old","epoch",7,7,true));
 assert(!luma::close_order::same_snapshot("epoch","epoch",6,7,true));
 assert(!luma::close_order::same_snapshot("epoch","epoch",7,7,false));
 const std::vector<int> previous{1,2},empty;
 assert(luma::observation_policy::retain(false,empty,previous)==previous);
 assert(luma::observation_policy::retain(true,empty,previous).empty());
 assert(luma::stream_intent::svt_preset(0)==13&&luma::stream_intent::svt_preset(1)==10&&luma::stream_intent::svt_preset(2)==8);
 auto legacy=persisted;const std::string options="{\"streamMode\":\"balanced\"}";const auto found=legacy.find(options);assert(found!=std::string::npos&&found>=4);legacy.erase(found-4,options.size()+4);legacy.replace(0,13,"LUMA-START-1\n");
 luma::start_intent::journal migrated("55555555-5555-5555-5555-555555555555",[](const auto&){return true;});assert(migrated.load(legacy));assert(migrated.intent(owner,operation)->stream_options.empty());
 assert(luma::stream_intent::capture_user_dpi(true,true,false));
 assert(!luma::stream_intent::capture_user_dpi(false,true,false));
 assert(!luma::stream_intent::capture_user_dpi(true,false,false));
 assert(!luma::stream_intent::capture_user_dpi(true,true,true));
 struct Stored{json value;std::shared_ptr<int> held;std::string request_signature;bool alive=true;};
 std::map<std::string,std::shared_ptr<Stored>> records;std::map<std::string,std::pair<std::string,json>> terminal;std::deque<std::string> order;
 for(int i=0;i<80;i++){auto op=std::make_shared<Stored>();op->value={{"state","needsForce"},{"displayRestored",true}};op->held=std::make_shared<int>(1);op->request_signature=std::to_string(i);records[std::to_string(i)]=op;
  op->alive=false;luma::close_store::reconcile(records,terminal,order,[](const auto&entry){return !entry.alive;});assert(records.size()<32);assert(!op->held);}
 assert(!terminal.empty()&&terminal.size()<=128&&order.size()<=128);
 auto pending_display=std::make_shared<Stored>();pending_display->value={{"state","needsForce"},{"displayRestored",false}};pending_display->held=std::make_shared<int>(1);pending_display->alive=false;records["pending-display"]=pending_display;
 luma::close_store::reconcile(records,terminal,order,[](const auto&entry){return !entry.alive;});assert(pending_display->value["state"]=="stopped"&&!pending_display->held);
 auto live=std::make_shared<Stored>();live->value={{"state","needsForce"},{"displayRestored",true}};live->held=std::make_shared<int>(1);records["live"]=live;
 luma::close_store::reconcile(records,terminal,order,[](const auto&entry){return !entry.alive;});assert(records.count("live")&&live->held);
 bool duplicate_rejected=false;try{luma::stream_intent::unique_object(R"({"schemaVersion":2,"schemaVersion":1})");}catch(...){duplicate_rejected=true;}assert(duplicate_rejected);
 std::cout<<"PASS native V2 parser, immutable journal, restart persistence, driver scale selection and backend preset mappings\n";
}
