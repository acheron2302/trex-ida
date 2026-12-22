#include "stl_id_db_detail.hpp"

#include <string>
#include <vector>

namespace trex::interproc {

namespace {

std::vector<std::string> split_list(const std::string &field)
{
  std::vector<std::string> out;
  if ( field.empty() || field == "-" )
    return out;
  std::string item;
  for ( size_t i = 0; i < field.size(); ++i )
  {
    const char c = field[i];
    if ( c == '\\' && i + 1 < field.size() )
    {
      item.push_back(c);
      item.push_back(field[i + 1]);
      ++i;
      continue;
    }
    if ( c == '|' )
    {
      out.push_back(detail::unescape_item(item));
      item.clear();
      continue;
    }
    item.push_back(c);
  }
  out.push_back(detail::unescape_item(item));
  return out;
}

} // namespace

bool parse_stl_db(const std::string &text, std::vector<StlRefRow> &rows, std::string &error)
{
  using C = detail::StlDbColumn;
  rows.clear();
  const std::string header = stl_db_header();
  size_t line_no = 0;
  size_t pos = 0;
  while ( pos <= text.size() )
  {
    const size_t nl = text.find('\n', pos);
    std::string line = nl == std::string::npos ? text.substr(pos) : text.substr(pos, nl - pos);
    if ( !line.empty() && line.back() == '\r' )
      line.pop_back();
    ++line_no;
    if ( nl == std::string::npos )
      pos = text.size() + 1;
    else
      pos = nl + 1;
    if ( line.empty() )
      continue;
    if ( line == header )
      continue;
    if ( line.compare(0, 7, "ea\tname") == 0 )
    {
      // A different header is malformed.
      if ( line != header )
      {
        error = "line " + std::to_string(line_no) + ": unexpected header";
        return false;
      }
      continue;
    }

    const std::vector<std::string> cols = detail::split_tabs(line);
    if ( cols.size() != detail::kStlDbColumnCount )
    {
      error = "line " + std::to_string(line_no) + ": expected 25 columns, got "
              + std::to_string(cols.size());
      return false;
    }

    StlRefRow r;
    if ( !detail::parse_hex_ea(cols[detail::col(C::Ea)], r.ea) )
    {
      error = "line " + std::to_string(line_no) + ": bad ea";
      return false;
    }
    r.name = detail::unescape_item(cols[detail::col(C::Name)]);
    if ( !detail::parse_bool(cols[detail::col(C::Auto)], r.auto_name)
      || !detail::parse_bool(cols[detail::col(C::Import)], r.is_import)
      || !detail::parse_bool(cols[detail::col(C::Flirt)], r.named_by_flirt) )
    {
      error = "line " + std::to_string(line_no) + ": bad boolean flag";
      return false;
    }
    uint64_t v = 0;
    if ( !detail::parse_u64_dec(cols[detail::col(C::Size)], v) || v > 0xFFFFFFFFull )
    {
      error = "line " + std::to_string(line_no) + ": bad size";
      return false;
    }
    r.size = (uint32_t)v;
    if ( !detail::parse_u64_dec(cols[detail::col(C::ArgCount)], v) || v > 0xFFFFFFFFull )
    {
      error = "line " + std::to_string(line_no) + ": bad arg_count";
      return false;
    }
    r.arg_count = (uint32_t)v;
    if ( !detail::parse_u64_dec(cols[detail::col(C::RetWidth)], v) || v > 0xFFFFFFFFull )
    {
      error = "line " + std::to_string(line_no) + ": bad ret_width";
      return false;
    }
    r.ret_width = (uint32_t)v;
    if ( !detail::parse_bool(cols[detail::col(C::Thunk)], r.thunk_like)
      || !detail::parse_bool(cols[detail::col(C::Mc)], r.has_microcode)
      || !detail::parse_bool(cols[detail::col(C::GtStl)], r.gt_stl) )
    {
      error = "line " + std::to_string(line_no) + ": bad boolean flag";
      return false;
    }
    r.gt_container = detail::unescape_item(cols[detail::col(C::GtContainer)]);
    r.gt_member = detail::unescape_item(cols[detail::col(C::GtMember)]);
    r.gt_element = detail::unescape_item(cols[detail::col(C::GtElement)]);

    for ( const std::string &item : split_list(cols[detail::col(C::Arg0Offsets)]) )
    {
      int64_t iv = 0;
      if ( !detail::parse_i64_dec(item, iv) )
      {
        error = "line " + std::to_string(line_no) + ": bad arg0_offsets item";
        return false;
      }
      r.arg0_offsets.push_back(iv);
    }
    for ( const std::string &item : split_list(cols[detail::col(C::AllocSizes)]) )
    {
      uint64_t iv = 0;
      if ( !detail::parse_u64_dec(item, iv) || iv > 0xFFFFFFFFull )
      {
        error = "line " + std::to_string(line_no) + ": bad alloc_sizes item";
        return false;
      }
      r.alloc_sizes.push_back((uint32_t)iv);
    }
    r.arg_types = split_list(cols[detail::col(C::ArgTypes)]);
    r.local_types = split_list(cols[detail::col(C::LocalTypes)]);
    r.strings = split_list(cols[detail::col(C::Strings)]);
    for ( const std::string &item : split_list(cols[detail::col(C::Callees)]) )
    {
      const size_t colon = item.find(':');
      if ( colon == std::string::npos )
      {
        error = "line " + std::to_string(line_no) + ": bad callees item";
        return false;
      }
      StlCallee c;
      if ( !detail::parse_hex_ea(item.substr(0, colon), c.ea) )
      {
        error = "line " + std::to_string(line_no) + ": bad callee ea";
        return false;
      }
      c.name = item.substr(colon + 1);
      r.callees.push_back(std::move(c));
    }
    const detail::StlDbColumn ref_cols[] = { C::Arg0Forward, C::VtableWrites, C::VtableReads,
                                             C::DataRefs };
    std::vector<uint64_t> *dsts[] = { &r.arg0_forward, &r.vtable_writes, &r.vtable_reads,
                                      &r.data_refs };
    for ( size_t ci = 0; ci < 4; ++ci )
    {
      for ( const std::string &item : split_list(cols[detail::col(ref_cols[ci])]) )
      {
        uint64_t ea = 0;
        if ( !detail::parse_hex_ea(item, ea) )
        {
          error = "line " + std::to_string(line_no) + ": bad reference ea";
          return false;
        }
        dsts[ci]->push_back(ea);
      }
    }
    const std::string &pat = cols[detail::col(C::Pattern)];
    if ( !pat.empty() && pat != "-" )
    {
      if ( pat.size() % 2 != 0 )
      {
        error = "line " + std::to_string(line_no) + ": odd pattern length";
        return false;
      }
      for ( size_t i = 0; i < pat.size(); i += 2 )
      {
        const char a = pat[i];
        const char b = pat[i + 1];
        if ( a == '?' && b == '?' )
        {
          r.bytes.push_back(0);
          r.mask.push_back(0);
          continue;
        }
        const int hi = detail::hex_digit(a);
        const int lo = detail::hex_digit(b);
        if ( hi < 0 || lo < 0 )
        {
          error = "line " + std::to_string(line_no) + ": bad pattern byte";
          return false;
        }
        r.bytes.push_back((uint8_t)((hi << 4) | lo));
        r.mask.push_back(1);
      }
    }
    rows.push_back(std::move(r));
  }
  return true;
}

} // namespace trex::interproc
