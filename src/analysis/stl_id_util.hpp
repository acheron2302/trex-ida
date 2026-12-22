#pragma once

#include <string>

namespace trex::interproc {

/// Strip leading `j_` / `__imp_` import-name prefixes repeatedly until none
/// remains.
std::string stl_strip_import_prefix(std::string s);

/// True when `s` starts with the NUL-terminated `prefix`.
bool stl_starts_with(const std::string &s, const char *prefix);

}  // namespace trex::interproc
