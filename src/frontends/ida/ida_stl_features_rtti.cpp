#include <ida.hpp>
#include <funcs.hpp>
#include <hexrays.hpp>
#include <bytes.hpp>
#include <name.hpp>
#include <nalt.hpp>
#include <segment.hpp>
#include <ua.hpp>
#include <xref.hpp>
#include <ida_sdk_macros.hpp>

#include "ida_stl_features_internal.hpp"
#include "analysis/stl_id_util.hpp"

#include <cstring>
#include <string>
#include <vector>

namespace trex::ida {

namespace {

std::string rtti_class_name(const char *raw)
{
  std::string s = raw != nullptr ? raw : "";
  if ( s.empty() )
    return "";
  if ( s[0] == '.' )
    s.erase(0, 1);
  if ( trex::interproc::stl_starts_with(s, "??_R0")
    || trex::interproc::stl_starts_with(s, "??_R1") )
    s.erase(0, 5);
  if ( s.size() >= 2 && s.compare(s.size() - 2, 2, "@8") == 0 )
    s.erase(s.size() - 2);
  if ( trex::interproc::stl_starts_with(s, "?A") )
    s.erase(0, 2);
  if ( !s.empty() && (s[0] == 'V' || s[0] == 'U' || s[0] == 'T' || s[0] == 'W') )
    s.erase(0, 1);
  if ( s.empty() )
    return "";

  std::vector<std::string> tokens;
  size_t start = 0;
  while ( start <= s.size() )
  {
    const size_t at = s.find('@', start);
    const std::string tok =
        at == std::string::npos ? s.substr(start) : s.substr(start, at - start);
    if ( !tok.empty() )
      tokens.push_back(tok);
    if ( at == std::string::npos )
      break;
    start = at + 1;
  }
  if ( tokens.empty() )
    return "";

  std::string container = tokens[0];
  bool is_template = false;
  if ( trex::interproc::stl_starts_with(container, "?$") )
  {
    container = container.substr(2);
    is_template = true;
  }
  if ( container.empty() )
    return "";

  bool in_std = false;
  if ( is_template )
  {
    for ( const std::string &tok : tokens )
    {
      if ( tok == "std" )
      {
        in_std = true;
        break;
      }
    }
  }
  else
  {
    in_std = tokens.size() >= 2 && tokens[1] == "std";
  }
  if ( !in_std )
    return "";
  if ( container.find_first_not_of("abcdefghijklmnopqrstuvwxyz"
                                   "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
       != std::string::npos )
    return "";
  return container;
}

} // namespace

namespace detail {

void collect_rtti_facts(trex::interproc::StlDbFacts &facts)
{
  const ea_t image_base = get_imagebase();
  if ( image_base == BADADDR )
    return;
  const int qty = get_segm_qty();
  std::vector<uint8_t> buf;
  const size_t kChunk = 1u << 20;
  for ( int i = 0; i < qty; ++i )
  {
    segment_info_t si;
    if ( !get_segment_info_by_num(&si, i, 0) )
      continue;
    if ( (si.get_perm() & SEGPERM_EXEC) != 0 )
      continue;
    if ( si.get_type() == SEG_XTRN )
      continue;
    const ea_t start = si.start_ea;
    const ea_t end = si.end_ea;
    if ( end <= start )
      continue;
    ea_t base = start;
    while ( base < end )
    {
      const size_t chunk = (size_t)std::min<uint64_t>((uint64_t)(end - base), kChunk);
      buf.resize(chunk);
      const ssize_t got = get_bytes(buf.data(), (ssize_t)chunk, base);
      if ( got >= 24 )
      {
        for ( size_t off = 0; off + 24 <= (size_t)got; off += 4 )
        {
          const uint8_t *p = buf.data() + off;
          const uint32_t sig = (uint32_t)p[0] | ((uint32_t)p[1] << 8)
                               | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
          if ( sig != 1 )
            continue;
          const uint32_t p_type = (uint32_t)p[12] | ((uint32_t)p[13] << 8)
                                  | ((uint32_t)p[14] << 16) | ((uint32_t)p[15] << 24);
          const uint32_t p_self = (uint32_t)p[20] | ((uint32_t)p[21] << 8)
                                  | ((uint32_t)p[22] << 16) | ((uint32_t)p[23] << 24);
          const ea_t col_ea = base + off;
          if ( (uint32_t)(col_ea - image_base) != p_self )
            continue;
          if ( p_type == 0 )
            continue;
          const ea_t td_ea = image_base + p_type;
          char namebuf[512];
          std::memset(namebuf, 0, sizeof(namebuf));
          const ssize_t n = get_bytes(namebuf, sizeof(namebuf) - 1, td_ea + 0x10);
          if ( n <= 0 )
            continue;
          namebuf[sizeof(namebuf) - 1] = '\0';
          const std::string cls = rtti_class_name(namebuf);
          if ( cls.empty() )
            continue;
          facts.vtable_class[(uint64_t)col_ea] = cls;
          for ( ea_t from = get_first_dref_to(col_ea); from != BADADDR;
                from = get_next_dref_to(col_ea, from) )
          {
            facts.vtable_class[(uint64_t)from] = cls;
            // The xref target is the slot holding &COL (vtable[-1]); the vtable address
            // used by code is the next slot.
            if ( getseg(from + 8) != nullptr )
              facts.vtable_class[(uint64_t)(from + 8)] = cls;
          }
        }
      }
      if ( chunk >= (size_t)(end - base) )
        break;
      base += (ea_t)(chunk - 24);
    }
  }
}

} // namespace detail

} // namespace trex::ida
