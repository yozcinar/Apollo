#pragma once
namespace luma::game_placement {
enum class context { initial, desktop, resume };
inline context classify(bool input_only,bool resuming,bool command,bool adopted,bool child,bool group,bool detached){
 if(input_only||(!command&&!adopted&&!child&&!group&&!detached))return context::desktop;
 return resuming?context::resume:context::initial;
}
template<class Session,class Owner,class String>
bool owner_current(const Session&now,const Session&before,const String&app,const String&client,const Owner&display,bool allowed){
 return now.session==before.session&&now.app==before.app&&now.app==app&&now.owner==before.owner&&now.owner==client&&
   display.session_matches(now.session,now.app,now.owner)&&allowed;
}
inline bool operation_current(bool locked,bool owner,bool token,bool display_owner,bool current_lease){
 return locked&&owner&&token&&display_owner&&current_lease;
}
template<class Lease,class String,class Owner>
bool lease_current(const Lease&lease,const String&token,const Owner&owner){
 return lease.at("token")==token&&lease.at("sessionID")==owner.session&&lease.at("appUUID")==owner.app&&
   lease.at("clientID")==owner.client&&lease.at("streamID")==owner.stream;
}
template<class Topology,class Lease,class Owned,class Name>
auto target_name(const Topology&topology,const Lease&lease,int width,int height,int fps,Owned owned,Name source_name){
 decltype(source_name(topology.paths.front())) name;
 for(const auto&path:topology.paths){
  if(!owned(path,lease))continue;
  if(!name.empty()||path.sourceInfo.modeInfoIdx>=topology.modes.size())return decltype(name){};
  const auto&mode=topology.modes[path.sourceInfo.modeInfoIdx].sourceMode;
  if(mode.width!=width||mode.height!=height||!path.targetInfo.refreshRate.Denominator||
    (unsigned long long)path.targetInfo.refreshRate.Numerator*1000!=(unsigned long long)fps*path.targetInfo.refreshRate.Denominator)return decltype(name){};
  name=source_name(path);
 }
 return name;
}
template<class Paths,class String,class Same>
bool game_image(const Paths&paths,const String&image,Same same){
 for(const auto&path:paths)if(same(path,image))return true;
 return false;
}
template<class Games>
Games candidates(const Games&known,const Games&observed,bool valid){
 if(!known.empty())return known;
 return valid&&observed.size()==1?observed:Games{};
}
// Placement is an operation-local observation, never process ownership.
template<class Games,class Resolve,class Place>
bool prepare(context mode,const Games& adopted,Resolve resolve,Place place){
 if(mode==context::desktop)return true;
 if(!adopted.empty())return place(adopted);
 if(mode==context::initial)return true; // The game has not been launched yet.
 const auto games=resolve();
 return !games.empty()&&place(games);
}
}
