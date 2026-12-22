#include "stl_id.hpp"
#include "stl_id_detail.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <fstream>
#include <iterator>
#include <map>
#include <string>
#include <vector>

namespace trex::interproc {

StlIdEngine::StlIdEngine(std::vector<StlFuncFeatures> features,
                         StlDbFacts facts, StlIdOptions options)
    : features_(std::move(features)),
      facts_(std::move(facts)),
      options_(std::move(options)) {}

bool StlIdEngine::load_reference_db(const std::string &path,
                                    std::string &error) {
  refs_.clear();
  refs_loaded_ = false;
  ref_error_.clear();
  if (path.empty()) {
    error = "empty reference database path";
    ref_error_ = error;
    return false;
  }
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    error = "could not open reference database: " + path;
    ref_error_ = error;
    return false;
  }
  const std::string text((std::istreambuf_iterator<char>(in)),
                         std::istreambuf_iterator<char>());
  std::string parse_error;
  std::vector<StlRefRow> rows;
  if (!parse_stl_db(text, rows, parse_error)) {
    error = "reference database " + path + ": " + parse_error;
    ref_error_ = error;
    return false;
  }
  refs_ = std::move(rows);
  refs_loaded_ = true;
  return true;
}

const StlIdStats &StlIdEngine::stats() const { return stats_; }

std::vector<StlIdRow> StlIdEngine::run() {
  std::vector<StlIdRow> report;
  stats_ = StlIdStats();
  try {
    stats_.functions = features_.size();
    stats_.reference_rows = refs_.size();

    if (!refs_loaded_ && !options_.reference_db_path.empty()) {
      std::string err;
      if (!load_reference_db(options_.reference_db_path, err))
        stats_.log.push_back("stl_id: " + err);
    }
    if (!refs_loaded_ && !ref_error_.empty())
      stats_.log.push_back("stl_id: " + ref_error_);

    // Enabled methods, in requested order (first occurrence wins).
    std::vector<StlIdMethod> enabled;
    std::array<bool, detail::kStlMethodCount> enabled_flags{};
    const std::vector<StlIdMethod> &requested =
        options_.methods.empty() ? default_stl_id_methods() : options_.methods;
    for (StlIdMethod m : requested) {
      const size_t mi = static_cast<size_t>(m);
      if (mi >= detail::kStlMethodCount) continue;
      if (!enabled_flags[mi]) {
        enabled_flags[mi] = true;
        enabled.push_back(m);
      }
    }

    const detail::StlRunIndexes indexes =
        detail::build_stl_indexes(features_, refs_);
    detail::StlMethodContext ctx{features_, facts_,  refs_,        options_,
                                 indexes,   nullptr, refs_loaded_, {}};

    auto is_unavailable = [&](StlIdMethod m) -> bool {
      if (!refs_loaded_ &&
          (m == StlIdMethod::ByteSignature || m == StlIdMethod::StringAnchor ||
           m == StlIdMethod::CallGraph || m == StlIdMethod::Similarity))
        return true;
      if (m == StlIdMethod::Rtti && facts_.vtable_class.empty()) return true;
      if (m == StlIdMethod::Flirt && options_.flirt_unavailable) return true;
      return false;
    };

    // Run order: Symbol and Rtti populate facts.known_class first; CallGraph
    // consumes the candidates of every other method.
    std::array<detail::StlCandidateRows, detail::kStlMethodCount> candidates;
    for (StlIdMethod m : detail::execution_method_order()) {
      const size_t mi = static_cast<size_t>(m);
      if (mi >= detail::kStlMethodCount || !enabled_flags[mi]) continue;
      if (is_unavailable(m)) {
        stats_.unavailable[m]++;
        std::string why;
        if (m == StlIdMethod::Rtti)
          why = "no RTTI structures found";
        else if (m == StlIdMethod::Flirt)
          why = "signature not applied";
        else
          why = ref_error_.empty() ? "no reference database" : ref_error_;
        stats_.log.push_back("stl_id: method " +
                             std::string(stl_id_method_name(m)) +
                             " unavailable (" + why + ")");
        continue;
      }

      std::map<uint64_t, StlIdCandidate> known_seed;
      ctx.known = nullptr;
      if (m == StlIdMethod::CallGraph) {
        // Seeds: every candidate produced by the methods above, in priority
        // order.
        for (StlIdMethod pm : detail::callgraph_seed_method_order()) {
          const size_t pmi = static_cast<size_t>(pm);
          if (pmi >= detail::kStlMethodCount) continue;
          for (const auto &entry : candidates[pmi]) {
            if (entry.first >= features_.size()) continue;
            const uint64_t ea = features_[entry.first].ea;
            StlIdCandidate &dst = known_seed[ea];
            for (const std::string &c : entry.second.containers) {
              if (!c.empty() &&
                  std::find(dst.containers.begin(), dst.containers.end(), c) ==
                      dst.containers.end())
                dst.containers.push_back(c);
            }
            for (const std::string &mm : entry.second.members) {
              if (!mm.empty() &&
                  std::find(dst.members.begin(), dst.members.end(), mm) ==
                      dst.members.end())
                dst.members.push_back(mm);
            }
            if (dst.name.empty() && !entry.second.name.empty()) {
              dst.name = entry.second.name;
              dst.element = entry.second.element;
              dst.evidence = entry.second.evidence;
              dst.confidence = entry.second.confidence;
            }
          }
        }
        ctx.known = &known_seed;
      }

      const auto t0 = std::chrono::steady_clock::now();
      try {
        candidates[mi] = detail::run_stl_method(m, ctx);
      } catch (const std::exception &e) {
        stats_.log.push_back("stl_id: method " +
                             std::string(stl_id_method_name(m)) +
                             " failed: " + e.what());
        candidates[mi].clear();
      } catch (...) {
        stats_.log.push_back("stl_id: method " +
                             std::string(stl_id_method_name(m)) +
                             " failed: unknown error");
        candidates[mi].clear();
      }
      const double secs =
          std::chrono::duration<double>(std::chrono::steady_clock::now() - t0)
              .count();
      stats_.seconds[m] += secs;
    }

    detail::StlCollapsedByMethod collapsed = detail::collapse_stl_candidates(
        features_, enabled, candidates, ctx.names);
    detail::append_stl_method_rows(features_, enabled, collapsed, stats_,
                                   report);
    detail::append_stl_fused_rows(features_, enabled, collapsed, stats_,
                                  report);
  } catch (const std::exception &e) {
    stats_.log.push_back(std::string("stl_id: error: ") + e.what());
  } catch (...) {
    stats_.log.push_back("stl_id: error: unknown");
  }
  return report;
}

}  // namespace trex::interproc
