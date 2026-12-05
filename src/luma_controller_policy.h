#pragma once
namespace luma::controller_policy {
inline const char* reason(bool configured,bool input_available,bool driver_available){return !configured?"configDisabled":!input_available?"inputUnavailable":!driver_available?"driverUnavailable":"ready";}
}
