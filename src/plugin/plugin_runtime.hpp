#pragma once

#include <string>
#include <vector>

#include <ida.hpp>
#include <funcs.hpp>

namespace trexida::plugin {

std::vector<func_t *> all_scope_functions();
std::string export_directory();
std::string export_base_path();
void write_text_file(const std::string &path, const std::string &text);

}  // namespace trexida::plugin
