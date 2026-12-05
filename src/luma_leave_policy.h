#pragma once
#include <algorithm>
#include <deque>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <tuple>

// Shared production admission/receipt/worker policy, independent of Windows.
namespace luma::leave_v2 {
struct intent {
  std::string operation,session,app,lease,owner;
  bool operator==(const intent& other)const {
    return std::tie(operation,session,app,lease,owner)==std::tie(other.operation,other.session,other.app,other.lease,other.owner);
  }
};
struct result {
  std::string outcome="busy";
  bool stream_stopped=false,display_restored=false;
  std::string error;
};
inline result failure(const char* code){return {"busy",false,false,code};}
struct observation {
  std::string session,app,owner,lease;
  bool busy=false,has_peers=false,exact_display=false,exact_restoration=false;
};
inline result admit(const intent& request,const observation& current){
  if(current.busy)return {};
  if(current.session.empty()){
    // This is a present-state absence proof, never a historical success claim.
    if(current.has_peers||!current.lease.empty())return {"changed"};
    return {"inactive",true,current.exact_restoration};
  }
  if(request.owner.empty()||current.owner!=request.owner)return {"notOwner"};
  if(current.session!=request.session||current.app!=request.app||!current.exact_display)return {"changed"};
  if(current.lease!=request.lease&&!(current.lease.empty()&&current.exact_restoration))return {"changed"};
  return {"reserved"};
}

class receipts {
  struct entry {intent scope;bool executing=true;std::optional<result> terminal;};
  using key=std::pair<std::string,std::string>;
  std::mutex mutex;
  std::map<key,entry> records;
  std::deque<key> order;
  static key identity(const intent& request){return {request.owner,request.operation};}
public:
  static constexpr std::size_t capacity=64;
  struct attempt {bool acquired=false;result reply;};
  attempt begin(const intent& request){
    std::lock_guard lock(mutex);const auto id=identity(request);
    if(auto it=records.find(id);it!=records.end()){
      if(!(it->second.scope==request))return {false,failure("operationChanged")};
      if(it->second.terminal)return {false,*it->second.terminal};
      if(it->second.executing)return {};
      it->second.executing=true;return {true,{}};
    }
    if(records.size()>=capacity){
      auto oldest=std::find_if(order.begin(),order.end(),[&](const key& value){return !records.at(value).executing;});
      if(oldest==order.end())return {false,failure("limit")};
      records.erase(*oldest);order.erase(oldest);
    }
    records.emplace(id,entry{request});order.push_back(id);return {true,{}};
  }
  void complete(const intent& request,const result& value){
    std::lock_guard lock(mutex);auto it=records.find(identity(request));
    if(it==records.end()||!(it->second.scope==request)||it->second.terminal)return;
    it->second.executing=false;
    // Busy and errors can retry the same immutable scope. Executing entries are
    // never evicted. Historical terminal receipts never inspect a successor.
    if(value.error.empty()&&value.outcome!="busy")it->second.terminal=value;
  }
  std::size_t size(){std::lock_guard lock(mutex);return records.size();}
};

template<class Effects> result execute(Effects& effects){
  const auto admission=effects.reserve();
  if(admission.outcome!="reserved"||!admission.error.empty())return admission;
  struct finally {Effects& effects;~finally(){effects.release_fence();}} release{effects};
  try {
    // Neither the lifecycle mutex nor the RTSP slot mutex is held here.
    if(!effects.stop_streams())return failure("sessionChanged");
    if(!effects.request_restore())return failure("cleanupFailed");
    if(!effects.detach())return failure("cleanupFailed");
    return {"left",true,effects.restored()};
  }catch(...){return failure("nativeUnavailable");}
}
} // namespace luma::leave_v2
