#pragma once
#include <cstdint>
#include <vector>
#include <optional>
namespace luma::virtual_display_policy {
struct path {std::uint64_t adapter;unsigned source,target;bool active,available;};
inline std::optional<std::size_t> select(const std::vector<path>& paths,std::uint64_t adapter,unsigned target){
 for(std::size_t i=0;i<paths.size();++i)if(paths[i].adapter==adapter&&paths[i].target==target&&paths[i].available&&paths[i].active)return i;
 for(std::size_t i=0;i<paths.size();++i){
  const auto& candidate=paths[i];
  if(candidate.adapter!=adapter||candidate.target!=target||!candidate.available)continue;
  if(candidate.active)return i;
  bool occupied=false;
  for(const auto& other:paths)if(other.active&&other.adapter==adapter&&other.source==candidate.source&&other.target!=target)occupied=true;
  if(!occupied)return i;
 }
 return std::nullopt;
}
}
