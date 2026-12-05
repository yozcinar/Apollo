#pragma once
#include <string>
#include <tuple>
namespace luma {
struct display_owner {
 std::string session,app,client,stream;
 bool empty()const{return session.empty()&&app.empty()&&client.empty()&&stream.empty();}
 bool session_matches(const std::string&s,const std::string&a,const std::string&c)const{return !session.empty()&&session==s&&app==a&&client==c;}
 bool operator==(const display_owner&o)const{return std::tie(session,app,client,stream)==std::tie(o.session,o.app,o.client,o.stream);}
 bool operator!=(const display_owner&o)const{return !(*this==o);}
};
}
