#include "stl_id_db_detail.hpp"

#include <array>
#include <string>
#include <vector>

namespace trex::interproc {

namespace {

template <typename T, typename F>
std::string join_list(const std::vector<T> &items, F to_string)
{
  if ( items.empty() )
    return "-";
  std::string out;
  for ( size_t i = 0; i < items.size(); ++i )
  {
    if ( i != 0 )
      out.push_back('|');
    out += detail::escape_item(to_string(items[i]));
  }
  return out;
}

} // namespace

std::string serialize_stl_row(const StlFuncFeatures &f)
{
  const StlNameInfo gt = parse_stl_name(f.name);
  std::array<std::string, detail::kStlDbColumnCount> cols;
  using C = detail::StlDbColumn;
  cols[detail::col(C::Ea)] = detail::hex_ea(f.ea);
  cols[detail::col(C::Name)] = detail::escape_item(f.name);
  cols[detail::col(C::Auto)] = f.auto_name ? "1" : "0";
  cols[detail::col(C::Import)] = f.is_import ? "1" : "0";
  cols[detail::col(C::Flirt)] = f.named_by_flirt ? "1" : "0";
  cols[detail::col(C::Size)] = std::to_string(f.size);
  cols[detail::col(C::ArgCount)] = std::to_string(f.arg_count);
  cols[detail::col(C::RetWidth)] = std::to_string(f.ret_width);
  cols[detail::col(C::Thunk)] = f.thunk_like ? "1" : "0";
  cols[detail::col(C::Mc)] = f.has_microcode ? "1" : "0";
  cols[detail::col(C::GtStl)] = gt.is_stl ? "1" : "0";
  cols[detail::col(C::GtContainer)] = detail::escape_item(gt.container);
  cols[detail::col(C::GtMember)] = detail::escape_item(gt.member);
  cols[detail::col(C::GtElement)] = detail::escape_item(gt.element);
  cols[detail::col(C::Arg0Offsets)] =
      join_list(f.arg0_offsets, [](int64_t v) { return std::to_string(v); });
  cols[detail::col(C::AllocSizes)] =
      join_list(f.alloc_sizes, [](uint32_t v) { return std::to_string(v); });
  cols[detail::col(C::ArgTypes)] =
      join_list(f.arg_types, [](const std::string &s) { return s; });
  cols[detail::col(C::LocalTypes)] =
      join_list(f.local_types, [](const std::string &s) { return s; });
  cols[detail::col(C::Strings)] =
      join_list(f.strings, [](const std::string &s) { return s; });
  cols[detail::col(C::Callees)] = join_list(f.callees, [](const StlCallee &c) {
    return detail::hex_ea(c.ea) + ":" + c.name;
  });
  cols[detail::col(C::Arg0Forward)] =
      join_list(f.arg0_forward, [](uint64_t v) { return detail::hex_ea(v); });
  cols[detail::col(C::VtableWrites)] =
      join_list(f.vtable_writes, [](uint64_t v) { return detail::hex_ea(v); });
  cols[detail::col(C::VtableReads)] =
      join_list(f.vtable_reads, [](uint64_t v) { return detail::hex_ea(v); });
  cols[detail::col(C::DataRefs)] =
      join_list(f.data_refs, [](uint64_t v) { return detail::hex_ea(v); });
  cols[detail::col(C::Pattern)] = detail::pattern_of(f);

  std::string out;
  for ( size_t i = 0; i < cols.size(); ++i )
  {
    if ( i != 0 )
      out.push_back('\t');
    out += cols[i];
  }
  return out;
}

std::string serialize_stl_db(const std::vector<StlFuncFeatures> &features)
{
  std::string out = stl_db_header();
  out.push_back('\n');
  for ( const StlFuncFeatures &f : features )
  {
    out += serialize_stl_row(f);
    out.push_back('\n');
  }
  return out;
}

} // namespace trex::interproc
