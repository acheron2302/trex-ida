#pragma once

#include <ida.hpp>
#include <funcs.hpp>
#include <hexrays.hpp>
#include <ida_sdk_macros.hpp>

#include <cstdint>
#include <string>
#include <vector>

#include <analysis/stl_id.hpp>

namespace trex::ida {

struct StlFeatureOptions {
  bool with_microcode =
      true;  ///< tier B; TREXIDA_STL_ID_MICROCODE=0 turns it off
  uint32_t max_signature_bytes = 4096;
  bool parse_rtti = true;
  std::string flirt_sig_path;  ///< full path to a .sig; empty = skip M1
};

struct StlFeatureResult {
  std::vector<trex::interproc::StlFuncFeatures> features;
  trex::interproc::StlDbFacts facts;
  int functions_failed = 0;
  int flirt_applied = 0;
  std::string log_text;
};

StlFeatureResult collect_stl_features(const std::vector<func_t *> &functions,
                                      const StlFeatureOptions &options);

enum class StlRenamePolicy { FusedOnly, FusedThenMethods };

struct StlRenameRecord {
  uint64_t ea = 0;
  std::string func;
  std::string name;
  std::string source_method;
  double confidence = 0.0;
  /// applied | applied-sanitised | skipped-not-applied | skipped-non-auto |
  /// skipped-conflict | skipped-disabled | failed
  std::string status;
};

/// Write names for the planned decisions into the IDB (never over a non-auto
/// name), add function comments and fill `journal` with one record per
/// decision. Returns the number of names applied.
int apply_stl_names(const std::vector<trex::interproc::StlIdRow> &rows,
                    bool write_names, StlRenamePolicy policy,
                    std::vector<StlRenameRecord> &journal,
                    std::string &log_text);

}  // namespace trex::ida
