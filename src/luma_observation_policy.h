#pragma once
namespace luma::observation_policy {
template<class Values> Values retain(bool valid,const Values&current,const Values&previous){return valid?current:previous;}
}
