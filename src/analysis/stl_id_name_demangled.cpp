#include "stl_id_detail.hpp"

#include <cctype>
#include <string>

namespace trex::interproc {

namespace detail {

/// Parse a demangled `std::container<args>::member` spelling.
StlNameInfo parse_demangled(const std::string &n)
{
  StlNameInfo out;
  const size_t scope = find_std_scope(n);
  if ( scope == std::string::npos )
    return out;

  const size_t id_start = scope + 5;
  size_t end = id_start;
  while ( end < n.size() && is_ident_char(n[end]) )
    ++end;
  if ( end == id_start )
    return out;
  out.container = n.substr(id_start, end - id_start);

  size_t after = end;
  if ( end < n.size() && n[end] == '<' )
  {
    int depth = 0;
    size_t close = std::string::npos;
    for ( size_t i = end; i < n.size(); ++i )
    {
      if ( n[i] == '<' )
        ++depth;
      else if ( n[i] == '>' )
      {
        --depth;
        if ( depth == 0 )
        {
          close = i;
          break;
        }
      }
    }
    if ( close == std::string::npos )
      return out;
    out.element = n.substr(end + 1, close - end - 1);
    while ( !out.element.empty()
         && std::isspace((unsigned char)out.element.front()) != 0 )
      out.element.erase(out.element.begin());
    while ( !out.element.empty()
         && std::isspace((unsigned char)out.element.back()) != 0 )
      out.element.pop_back();
    after = close + 1;
  }
  if ( n.compare(after, 2, "::") != 0 )
    return out;
  const size_t m_start = after + 2;
  size_t m_end = m_start;
  while ( m_end < n.size() && is_ident_char(n[m_end]) )
    ++m_end;
  if ( m_end == m_start )
    return out;
  out.member = n.substr(m_start, m_end - m_start);
  out.is_stl = true;
  out.element_is_pointer = out.element.find('*') != std::string::npos;
  return out;
}

} // namespace detail

std::string stl_container_from_type(const std::string &type)
{
  size_t pos = detail::find_std_scope(type);
  while ( pos != std::string::npos )
  {
    const size_t id_start = pos + 5;
    size_t end = id_start;
    while ( end < type.size() && detail::is_ident_char(type[end]) )
      ++end;
    if ( end > id_start )
    {
      const std::string id = type.substr(id_start, end - id_start);
      if ( id == "string" || id == "wstring" )
        return "basic_string";
      return id;
    }
    pos = detail::find_std_scope(type, pos + 5);
  }
  return "";
}

} // namespace trex::interproc
