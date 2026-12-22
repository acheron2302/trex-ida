#pragma once

#include "stl_id.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace trex::interproc::detail {

/// Fixed column order of the reference / ground-truth TSV.
enum class StlDbColumn : size_t
{
  Ea = 0,
  Name,
  Auto,
  Import,
  Flirt,
  Size,
  ArgCount,
  RetWidth,
  Thunk,
  Mc,
  GtStl,
  GtContainer,
  GtMember,
  GtElement,
  Arg0Offsets,
  AllocSizes,
  ArgTypes,
  LocalTypes,
  Strings,
  Callees,
  Arg0Forward,
  VtableWrites,
  VtableReads,
  DataRefs,
  Pattern,
  Count = 25,
};

constexpr size_t kStlDbColumnCount = static_cast<size_t>(StlDbColumn::Count);

constexpr size_t col(StlDbColumn column)
{
  return static_cast<size_t>(column);
}

std::string hex_ea(uint64_t ea);
bool parse_hex_ea(const std::string &s, uint64_t &out);
bool parse_u64_dec(const std::string &s, uint64_t &out);
bool parse_i64_dec(const std::string &s, int64_t &out);
std::string escape_item(const std::string &s);
std::string unescape_item(const std::string &s);
std::string pattern_of(const StlFuncFeatures &f);
std::vector<std::string> split_tabs(const std::string &line);
bool parse_bool(const std::string &s, bool &out);
int hex_digit(char c);

} // namespace trex::interproc::detail
