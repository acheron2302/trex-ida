#include <string>
#include <utility>
#include <vector>

#include <ida.hpp>
#include <funcs.hpp>
#include <kernwin.hpp>
#include <loader.hpp>
#include <ida_sdk_macros.hpp>

#include "plugin_stl_id.hpp"
#include "plugin_runtime.hpp"

#include "analysis/stl_id.hpp"
#include "ida_stl_features.hpp"

namespace trexida::plugin {

namespace {

void run_stl_id_impl(bool force_all_methods,
                     trex::ida::StlRenamePolicy policy) {
  const std::vector<func_t *> functions = all_scope_functions();

  qstring out_dir;
  const bool headless =
      qgetenv("TREXIDA_OUTPUT_DIR", &out_dir) && !out_dir.empty();
  const bool gui = !headless && is_idaq();

  trex::ida::StlFeatureOptions feature_options;
  std::string ref_path;
  {
    qstring value;
    if (qgetenv("TREXIDA_STL_ID_MICROCODE", &value) && !value.empty() &&
        std::string(value.c_str()) == "0")
      feature_options.with_microcode = false;
    if (qgetenv("TREXIDA_STL_SIG", &value) && !value.empty())
      feature_options.flirt_sig_path = value.c_str();
    if (qgetenv("TREXIDA_STL_REF", &value) && !value.empty())
      ref_path = value.c_str();
  }

  std::string mode = "recognize";
  if (!force_all_methods) {
    qstring value;
    if (qgetenv("TREXIDA_STL_ID_MODE", &value) && !value.empty())
      mode = value.c_str();
  }

  if (gui && mode != "export-db") {
    if (ref_path.empty()) {
      char *picked =
          ask_file(false, "*.tsv", "STL reference database|*.tsv|All files|*");
      if (picked != nullptr && picked[0] != '\0')
        ref_path = picked;
      else
        msg("[trexida] stl_id: no reference database selected\n");
    }
    if (feature_options.flirt_sig_path.empty()) {
      char *picked = ask_file(false, "*.sig",
                              "FLIRT signature (optional)|*.sig|All files|*");
      if (picked != nullptr && picked[0] != '\0')
        feature_options.flirt_sig_path = picked;
    }
  }

  msg("[trexida] stl_id: %d function(s), mode=%s%s\n", (int)functions.size(),
      mode.c_str(), feature_options.with_microcode ? "" : " (tier A only)");

  if (gui)
    show_wait_box("TRex: collecting STL features (%d function(s))...",
                  (int)functions.size());

  struct WaitBoxGuard {
    bool shown = false;
    ~WaitBoxGuard() {
      if (shown) hide_wait_box();
    }
  } wait_box;
  wait_box.shown = gui;

  trex::ida::StlFeatureResult collected;
  try {
    collected = trex::ida::collect_stl_features(functions, feature_options);
  } catch (...) {
    if (gui) hide_wait_box();
    wait_box.shown = false;
    throw;
  }
  if (gui) {
    replace_wait_box("TRex: identifying STL functions (%d feature(s))...",
                     (int)collected.features.size());
  }
  if (!collected.log_text.empty()) msg("%s", collected.log_text.c_str());
  msg("[trexida] stl_id: collected %d function(s), %d microcode failure(s), %d "
      "flirt match(es)\n",
      (int)collected.features.size(), collected.functions_failed,
      collected.flirt_applied);

  if (mode == "export-db") {
    const std::string text =
        trex::interproc::serialize_stl_db(collected.features);
    write_text_file(export_base_path() + ".trex.stlref.tsv", text);
    msg("[trexida] stl_id: exported %d reference row(s)\n",
        (int)collected.features.size());
    return;
  }

  trex::interproc::StlIdOptions options;
  options.flirt_unavailable =
      !feature_options.flirt_sig_path.empty() && collected.flirt_applied == 0;
  if (force_all_methods) {
    for (uint8_t i = 0; i < (uint8_t)trex::interproc::StlIdMethod::Count; ++i)
      options.methods.push_back((trex::interproc::StlIdMethod)i);
    msg("[trexida] stl_id: all methods enabled by action\n");
  } else {
    qstring value;
    if (qgetenv("TREXIDA_STL_ID", &value) && !value.empty()) {
      const std::string spec = value.c_str();
      if (spec == "all") {
        for (uint8_t i = 0; i < (uint8_t)trex::interproc::StlIdMethod::Count;
             ++i)
          options.methods.push_back((trex::interproc::StlIdMethod)i);
      } else {
        size_t start = 0;
        while (start <= spec.size()) {
          const size_t comma = spec.find(',', start);
          const std::string item =
              (comma == std::string::npos ? spec.substr(start)
                                          : spec.substr(start, comma - start));
          if (!item.empty()) {
            trex::interproc::StlIdMethod method =
                trex::interproc::StlIdMethod::Symbol;
            if (trex::interproc::stl_id_method_from_name(item, method))
              options.methods.push_back(method);
            else
              msg("[trexida] stl_id: unknown method '%s' (ignored)\n",
                  item.c_str());
          }
          if (comma == std::string::npos) break;
          start = comma + 1;
        }
      }
    }
  }
  bool write_names = true;
  if (!force_all_methods) {
    qstring value;
    if (qgetenv("TREXIDA_STL_ID_APPLY", &value) && !value.empty() &&
        std::string(value.c_str()) == "0")
      write_names = false;
  }

  if (!ref_path.empty()) options.reference_db_path = ref_path;

  trex::interproc::StlIdEngine engine(std::move(collected.features),
                                      collected.facts, options);
  if (!ref_path.empty()) {
    std::string err;
    if (!engine.load_reference_db(ref_path, err))
      msg("[trexida] stl_id: %s\n", err.c_str());
  } else {
    msg("[trexida] stl_id: no reference database (TREXIDA_STL_REF); "
        "bytesig/string/callgraph/"
        "similarity skipped\n");
  }

  const std::vector<trex::interproc::StlIdRow> rows = engine.run();
  const trex::interproc::StlIdStats &stats = engine.stats();
  for (const std::string &line : stats.log) msg("%s\n", line.c_str());

  auto cell = [](const std::string &s) {
    std::string out = s;
    for (char &c : out) {
      if (c == '\t' || c == '\r' || c == '\n') c = ' ';
    }
    return out;
  };

  std::string tsv =
      "func_ea\tfunc\tmethod\tconfidence\tcontainer\tmember\telement\tname\t"
      "evidence\tapplied\n";
  for (const trex::interproc::StlIdRow &row : rows) {
    qstring ea;
    ea.sprnt("%llX", (unsigned long long)row.ea);
    qstring conf;
    conf.sprnt("%.3f", row.confidence);
    tsv += ea.c_str();
    tsv += "\t" + cell(row.func);
    tsv += "\t" + cell(row.method);
    tsv += "\t" + std::string(conf.c_str());
    tsv += "\t" + cell(row.container);
    tsv += "\t" + cell(row.member);
    tsv += "\t" + cell(row.element);
    tsv += "\t" + cell(row.name);
    tsv += "\t" + cell(row.evidence);
    tsv += row.applied ? "\t1\n" : "\t0\n";
  }
  write_text_file(export_base_path() + ".trex.stl.tsv", tsv);

  std::string apply_log;
  std::vector<trex::ida::StlRenameRecord> journal;
  const int applied =
      trex::ida::apply_stl_names(rows, write_names, policy, journal, apply_log);
  if (!apply_log.empty()) msg("%s", apply_log.c_str());

  std::string journal_tsv =
      "func_ea\tfunc\tname\tsource_method\tconfidence\tstatus\n";
  int journal_fused = 0;
  int journal_methods = 0;
  int journal_conflicts = 0;
  int journal_skipped = 0;
  int journal_failed = 0;
  for (const trex::ida::StlRenameRecord &record : journal) {
    qstring ea;
    ea.sprnt("%llX", (unsigned long long)record.ea);
    qstring conf;
    conf.sprnt("%.3f", record.confidence);
    journal_tsv += ea.c_str();
    journal_tsv += "\t" + cell(record.func);
    journal_tsv += "\t" + cell(record.name);
    journal_tsv += "\t" + cell(record.source_method);
    journal_tsv += "\t" + std::string(conf.c_str());
    journal_tsv += "\t" + cell(record.status);
    journal_tsv += "\n";

    if (record.status == "applied" || record.status == "applied-sanitised") {
      if (record.source_method == "fused")
        ++journal_fused;
      else
        ++journal_methods;
    } else if (record.status == "skipped-conflict")
      ++journal_conflicts;
    else if (record.status == "skipped-not-applied" ||
             record.status == "skipped-non-auto" ||
             record.status == "skipped-disabled")
      ++journal_skipped;
    else if (record.status == "failed")
      ++journal_failed;
  }
  write_text_file(export_base_path() + ".trex.stl.rename.tsv", journal_tsv);

  for (uint8_t i = 0; i < (uint8_t)trex::interproc::StlIdMethod::Count; ++i) {
    const trex::interproc::StlIdMethod m = (trex::interproc::StlIdMethod)i;
    const auto named = stats.named.find(m);
    const auto container = stats.container_level.find(m);
    const auto unavailable = stats.unavailable.find(m);
    const auto seconds = stats.seconds.find(m);
    msg("[trexida] stl_id %-10s named=%d container=%d unavailable=%d "
        "seconds=%.2f\n",
        trex::interproc::stl_id_method_name(m),
        named != stats.named.end() ? (int)named->second : 0,
        container != stats.container_level.end() ? (int)container->second : 0,
        unavailable != stats.unavailable.end() ? (int)unavailable->second : 0,
        seconds != stats.seconds.end() ? seconds->second : 0.0);
  }
  msg("[trexida] stl_id: %d name(s) applied, conflicts=%d, "
      "element-unverified=%d, "
      "reference rows=%d, apply=%s\n",
      applied, (int)stats.conflicts, (int)stats.element_unverified,
      (int)stats.reference_rows, write_names ? "on" : "off");
  msg("[trexida] stl_id: rename journal: fused=%d methods=%d conflicts=%d "
      "skipped=%d failed=%d\n",
      journal_fused, journal_methods, journal_conflicts, journal_skipped,
      journal_failed);
}

}  // namespace

/// Recognise C++ standard-library functions without symbols, name them, and
/// write the report.
void run_stl_id() {
  run_stl_id_impl(false, trex::ida::StlRenamePolicy::FusedOnly);
}

void run_stl_id_rename_all() {
  run_stl_id_impl(true, trex::ida::StlRenamePolicy::FusedThenMethods);
}

}  // namespace trexida::plugin
