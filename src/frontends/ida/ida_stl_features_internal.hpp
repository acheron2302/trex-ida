#pragma once

#include "ida_stl_features.hpp"

#include <map>
#include <string>
#include <vector>

namespace trex::ida::detail {

std::string func_name_at(ea_t ea);

void collect_rtti_facts(trex::interproc::StlDbFacts &facts);

std::map<ea_t, std::string> apply_flirt(const std::vector<func_t *> &functions,
                                        const StlFeatureOptions &options,
                                        int &matches, std::string &log_text);

void collect_microcode_features(func_t *pfn,
                                trex::interproc::StlFuncFeatures &f,
                                const trex::interproc::StlDbFacts &facts,
                                int &functions_failed, std::string &log_text);

}  // namespace trex::ida::detail
