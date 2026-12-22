#include "stl_id_util.hpp"

#include <cstring>

namespace trex::interproc {

std::string stl_strip_import_prefix(std::string s)
{
  bool changed = true;
  while ( changed )
  {
    changed = false;
    if ( stl_starts_with(s, "j_") )
    {
      s.erase(0, 2);
      changed = true;
    }
    if ( stl_starts_with(s, "__imp_") )
    {
      s.erase(0, 6);
      changed = true;
    }
  }
  return s;
}

bool stl_starts_with(const std::string &s, const char *prefix)
{
  const size_t n = std::strlen(prefix);
  return s.size() >= n && s.compare(0, n, prefix) == 0;
}

} // namespace trex::interproc
