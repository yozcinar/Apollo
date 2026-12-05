#pragma once
namespace luma::close_store {
template<class Records,class Terminal,class Order,class Stopped>
void reconcile(Records&records,Terminal&terminal,Order&order,Stopped stopped){
 for(auto&entry:records){auto&op=entry.second;
  if((op->value["state"]=="needsForce"||op->value["state"]=="failed")&&op->value["displayRestored"]==true&&stopped(*op)){
   op->value["state"]="stopped";op->value["errorCode"]="none";op->held.reset();
  }
 }
 if(records.size()>=32)for(auto it=records.begin();it!=records.end()&&records.size()>16;){
  if(it->second->value["state"]=="stopped"){
   terminal[it->first]={it->second->request_signature,it->second->value};order.push_back(it->first);
   while(order.size()>128){terminal.erase(order.front());order.pop_front();}it=records.erase(it);
  }else ++it;
 }
}
}
