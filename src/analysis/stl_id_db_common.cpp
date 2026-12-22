#include "stl_id_db_detail.hpp"

#include <cstdio>
#include <cstdlib>
#include <cerrno>
#include <cstring>

namespace trex::interproc::detail {

std::string hex_ea(uint64_t ea)
{
  char buf[32];
  std::snprintf(buf, sizeof(buf), "%llX", (unsigned long long)ea);
  return std::string(buf);
}

bool parse_hex_ea(const std::string &s, uint64_t &out)
{
  if ( s.empty() )
    return false;
  char *end = nullptr;
  errno = 0;
  const unsigned long long v = std::strtoull(s.c_str(), &end, 16);
  if ( errno != 0 || end == s.c_str() || *end != '\0' )
    return false;
  out = (uint64_t)v;
  return true;
}

bool parse_u64_dec(const std::string &s, uint64_t &out)
{
  if ( s.empty() )
    return false;
  char *end = nullptr;
  errno = 0;
  const unsigned long long v = std::strtoull(s.c_str(), &end, 10);
  if ( errno != 0 || end == s.c_str() || *end != '\0' )
    return false;
  out = (uint64_t)v;
  return true;
}

bool parse_i64_dec(const std::string &s, int64_t &out)
{
  if ( s.empty() )
    return false;
  char *end = nullptr;
  errno = 0;
  const long long v = std::strtoll(s.c_str(), &end, 10);
  if ( errno != 0 || end == s.c_str() || *end != '\0' )
    return false;
  out = (int64_t)v;
  return true;
}

std::string escape_item(const std::string &s)
{
  std::string out;
  out.reserve(s.size());
  for ( char c : s )
  {
    switch ( c )
    {
      case '|': out += "\\|"; break;
      case '\t': out += "\\t"; break;
      case '\r': out += "\\r"; break;
      case '\n': out += "\\n"; break;
      default: out.push_back(c); break;
    }
  }
  return out;
}

std::string unescape_item(const std::string &s)
{
  std::string out;
  out.reserve(s.size());
  for ( size_t i = 0; i < s.size(); ++i )
  {
    if ( s[i] == '\\' && i + 1 < s.size() )
    {
      const char n = s[i + 1];
      if ( n == '|' )
      {
        out.push_back('|');
        ++i;
        continue;
      }
      if ( n == 't' )
      {
        out.push_back('\t');
        ++i;
        continue;
      }
      if ( n == 'r' )
      {
        out.push_back('\r');
        ++i;
        continue;
      }
      if ( n == 'n' )
      {
        out.push_back('\n');
        ++i;
        continue;
      }
    }
    out.push_back(s[i]);
  }
  return out;
}

std::string pattern_of(const StlFuncFeatures &f)
{
  if ( f.bytes.empty() )
    return "";
  std::string out;
  out.reserve(f.bytes.size() * 2);
  char buf[4];
  for ( size_t i = 0; i < f.bytes.size(); ++i )
  {
    const bool defined = i < f.mask.size() ? f.mask[i] != 0 : true;
    if ( defined )
    {
      std::snprintf(buf, sizeof(buf), "%02X", (unsigned)f.bytes[i]);
      out += buf;
    }
    else
    {
      out += "??";
    }
  }
  return out;
}

std::vector<std::string> split_tabs(const std::string &line)
{
  std::vector<std::string> out;
  size_t start = 0;
  while ( true )
  {
    const size_t tab = line.find('\t', start);
    if ( tab == std::string::npos )
    {
      out.push_back(line.substr(start));
      break;
    }
    out.push_back(line.substr(start, tab - start));
    start = tab + 1;
  }
  return out;
}

bool parse_bool(const std::string &s, bool &out)
{
  if ( s == "0" || s == "false" )
  {
    out = false;
    return true;
  }
  if ( s == "1" || s == "true" )
  {
    out = true;
    return true;
  }
  return false;
}

int hex_digit(char c)
{
  if ( c >= '0' && c <= '9' )
    return c - '0';
  if ( c >= 'a' && c <= 'f' )
    return c - 'a' + 10;
  if ( c >= 'A' && c <= 'F' )
    return c - 'A' + 10;
  return -1;
}

} // namespace trex::interproc::detail

namespace trex::interproc {

const char *stl_db_header()
{
  return "ea\tname\tauto\timport\tflirt\tsize\targ_count\tret_width\tthunk\tmc\tgt_stl\t"
         "gt_container\tgt_member\tgt_element\targ0_offsets\talloc_sizes\targ_types\t"
         "local_types\tstrings\tcallees\targ0_forward\tvtable_writes\tvtable_reads\t"
         "data_refs\tpattern";
}

} // namespace trex::interproc
