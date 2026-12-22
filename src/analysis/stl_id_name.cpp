#include "stl_id.hpp"
#include "stl_id_detail.hpp"
#include "stl_id_util.hpp"

#include <cctype>
#include <string>

namespace trex::interproc {

namespace detail {

bool is_ident_char(char c)
{
  return std::isalnum((unsigned char)c) != 0 || c == '_';
}

size_t find_std_scope(const std::string &s, size_t start)
{
  size_t pos = start;
  while ( (pos = s.find("std::", pos)) != std::string::npos )
  {
    if ( pos == 0 || (!is_ident_char(s[pos - 1]) && s[pos - 1] != ':') )
      return pos;
    pos += 5;
  }
  return std::string::npos;
}

} // namespace detail

StlNameInfo parse_stl_name(const std::string &name)
{
  if ( name.empty() )
    return StlNameInfo();
  const std::string s = stl_strip_import_prefix(name);
  if ( s.empty() )
    return StlNameInfo();
  if ( s[0] == '?' )
    return detail::parse_mangled(s);
  if ( s.find("std::") != std::string::npos )
    return detail::parse_demangled(s);
  return StlNameInfo();
}

} // namespace trex::interproc
