#pragma once
#include <string>
namespace luma::close_order {
template<class Restore,class Close> bool run(Restore restore,Close close){if(!restore())return false;close();return true;}
inline bool same_snapshot(const std::string&epoch,const std::string&actual_epoch,unsigned long long revision,unsigned long long actual_revision,bool valid){return valid&&!epoch.empty()&&epoch==actual_epoch&&revision==actual_revision;}
inline bool same_scope(const std::string&session,const std::string&owner,const std::string&lease,const std::string&actual_session,const std::string&actual_owner,const std::string&actual_lease){return !session.empty()&&!owner.empty()&&!lease.empty()&&session==actual_session&&owner==actual_owner&&lease==actual_lease;}
}
