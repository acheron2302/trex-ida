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
#include <ida_sdk_compat.hpp>

#include "ida_stl_features.hpp"

#include <string>
#include <vector>

namespace trex::ida {

namespace {

std::string ea_decimal(uint64_t ea) {
  return std::to_string((unsigned long long)ea);
}

}  // namespace

int apply_stl_names(const std::vector<trex::interproc::StlIdRow> &rows,
                    bool write_names, StlRenamePolicy policy,
                    std::vector<StlRenameRecord> &journal,
                    std::string &log_text) {
  using trex::interproc::plan_stl_renames;
  using trex::interproc::StlIdRow;
  using trex::interproc::StlRenameDecision;

  const std::vector<StlRenameDecision> decisions =
      plan_stl_renames(rows, policy == StlRenamePolicy::FusedThenMethods);

  // Fused-row comments: unchanged from the original pass.
  for (const StlIdRow &row : rows) {
    if (row.method != "fused") continue;
    if (row.ea == 0) continue;
    if (row.container.empty() && row.member.empty() && row.name.empty())
      continue;

    qstring cmt;
    cmt.sprnt("trex: %s::%s via %s (conf %.2f)", row.container.c_str(),
              row.member.c_str(), row.method.c_str(), row.confidence);
    set_func_cmt_at((ea_t)row.ea, cmt.c_str(), true);
  }

  // Names sourced from a per-method row carry that method's comment instead.
  for (const StlRenameDecision &decision : decisions) {
    if (decision.ea == 0) continue;
    if (decision.source_method.empty() || decision.source_method == "fused" ||
        decision.name.empty())
      continue;
    qstring cmt;
    cmt.sprnt("trex: %s::%s via %s (conf %.2f)", decision.container.c_str(),
              decision.member.c_str(), decision.source_method.c_str(),
              decision.confidence);
    set_func_cmt_at((ea_t)decision.ea, cmt.c_str(), true);
  }

  int applied = 0;
  int skipped = 0;
  for (const StlRenameDecision &decision : decisions) {
    if (!decision.conflict && decision.name.empty()) continue;

    StlRenameRecord record;
    record.ea = decision.ea;
    record.func = decision.func;
    record.name = decision.name;
    record.source_method = decision.source_method;
    record.confidence = decision.confidence;

    if (decision.conflict) {
      record.status = "skipped-conflict";
      journal.push_back(record);
      log_text += "trexida: stl_id: rename conflict at " +
                  ea_decimal(decision.ea) + ": methods disagree, not renamed\n";
      continue;
    }
    if (!write_names) {
      record.status = "skipped-disabled";
      ++skipped;
      journal.push_back(record);
      continue;
    }
    if (!decision.applied) {
      record.status = "skipped-not-applied";
      ++skipped;
      journal.push_back(record);
      continue;
    }
    const flags64_t flags = get_full_flags((ea_t)decision.ea);
    if (!has_auto_name(flags) && !has_dummy_name(flags)) {
      record.status = "skipped-non-auto";
      ++skipped;
      journal.push_back(record);
      log_text += "trexida: stl_id: not renaming non-auto function at " +
                  ea_decimal(decision.ea) + " (kept " + decision.name + ")\n";
      continue;
    }
    if (set_name((ea_t)decision.ea, decision.name.c_str(),
                 SN_FORCE | SN_NOWARN)) {
      record.status = "applied";
      ++applied;
      journal.push_back(record);
      continue;
    }
    if (set_name((ea_t)decision.ea, decision.name.c_str(),
                 SN_FORCE | SN_NOWARN | SN_NOCHECK)) {
      record.status = "applied-sanitised";
      ++applied;
      journal.push_back(record);
      log_text += "trexida: stl_id: sanitised name applied at " +
                  ea_decimal(decision.ea) + ": " + decision.name + "\n";
      continue;
    }
    record.status = "failed";
    ++skipped;
    journal.push_back(record);
    log_text += "trexida: stl_id: could not set name at " +
                ea_decimal(decision.ea) + ": " + decision.name + "\n";
  }
  if (skipped != 0)
    log_text +=
        "trexida: stl_id: " + std::to_string(skipped) + " name(s) skipped\n";
  return applied;
}

}  // namespace trex::ida
