#include "stl_id.hpp"

namespace trex::interproc {

const std::vector<StlStringAnchor> &stl_string_anchors()
{
  // Read out of the local MSVC 14.44 headers (paths and lines in the plan).
  static const std::vector<StlStringAnchor> table = {
    { "vector too long", { "vector" } },
    { "vector<bool> too long", { "vector" } },
    { "invalid vector subscript", { "vector" } },
    { "invalid vector<bool> subscript", { "vector" } },
    { "string too long", { "basic_string" } },
    { "invalid string position", { "basic_string" } },
    { "map/set too long", { "map", "set" } },
    { "unordered_map/set too long", { "unordered_map", "unordered_set" } },
    { "invalid hash bucket count", { "unordered_map", "unordered_set" } },
    { "deque<T> too long", { "deque" } },
    { "invalid deque<T> subscript", { "deque" } },
    { "list too long", { "list" } },
    { "size is too long for _Size_type", {} },
  };
  return table;
}

} // namespace trex::interproc
