#pragma once

// Internal, IDA-free API shared by the STL recogniser's engine, method files
// and indexes. Not part of the public `stl_id.hpp` surface.

#include "stl_id.hpp"

#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace trex::interproc::detail {

using StlCandidateRows = std::vector<std::pair<size_t, StlIdCandidate>>;

struct StlRefEntry {
  const StlRefRow *row;
  size_t index;
};

constexpr size_t kStlMethodCount = static_cast<size_t>(StlIdMethod::Count);

struct StlCollapsed {
  StlIdCandidate candidate;
  bool element_unverified = false;
};

struct StlRunIndexes {
  std::map<uint64_t, size_t> feature_index;
  std::map<uint64_t, std::vector<uint64_t>> feature_callers;
  std::map<uint64_t, std::vector<uint64_t>> ref_callers;
  std::map<uint32_t, std::vector<StlRefEntry>> refs_by_size;
  std::map<std::string, std::vector<StlRefEntry>> refs_by_container;
  std::map<uint64_t, StlRefEntry> refs_by_ea;
  std::vector<std::set<std::string>> ref_callee_names;
};

/// Pure name parsing/classification cache. Keys are raw names.
class StlNameCache {
 public:
  StlNameInfo parse(const std::string &name) const;
  std::string class_of(const std::string &name) const;
  std::string_view class_of_view(const std::string &name) const;

 private:
  mutable std::map<std::string, StlNameInfo> parsed_;
  mutable std::map<std::string, std::string> classes_;
};

struct StlMethodContext {
  const std::vector<StlFuncFeatures> &features;
  StlDbFacts &facts;
  const std::vector<StlRefRow> &refs;
  const StlIdOptions &options;
  const StlRunIndexes &indexes;
  const std::map<uint64_t, StlIdCandidate> *known;
  bool refs_loaded;
  StlNameCache names;
};

struct KnState {
  std::vector<std::string> containers;
  std::vector<std::string> members;
  std::string name;
  std::string element;
  std::string evidence;
  double confidence = 0.0;

  void add_container(const std::string &c);
  void add_member(const std::string &m);
};

struct StlBehaviourSignature {
  uint32_t arg_count;
  uint32_t ret_width;
  std::set<int64_t> offsets;
  std::set<std::string> strings;
  std::set<std::string> callee_classes;
};

struct SimSig {
  std::vector<int64_t> offsets;
  std::vector<std::string> strings;
  std::vector<std::string_view> callee_classes;
  std::vector<std::string_view> caller_classes;
  uint32_t arg_count = 0;
  uint32_t ret_width = 0;
};

// ------------------------------------------------------------ name parsing
bool is_ident_char(char c);
size_t find_std_scope(const std::string &s, size_t start = 0);
StlNameInfo parse_mangled(const std::string &n);
StlNameInfo parse_demangled(const std::string &n);

// ------------------------------------------------------------ shared helpers
std::string known_token_for_name(const std::string &raw_name);
std::string class_of_name(const std::string &name, StlNameCache &cache);
void remember_known_class(StlMethodContext &ctx, uint64_t ea,
                          const std::string &token);
const StlFuncFeatures *feature_by_ea(const StlMethodContext &ctx, uint64_t ea);
bool destructor_like(const StlMethodContext &ctx, const StlFuncFeatures &f);
void seed_state(KnState &ks, const StlIdCandidate &c);
StlIdCandidate state_to_candidate(const KnState &ks,
                                  const std::string &evidence,
                                  double confidence);
bool bytes_match(const StlFuncFeatures &f, const StlRefRow &r,
                 uint32_t max_mismatch, uint32_t &mismatches);
bool callee_check(const std::set<std::string> &target_names,
                  const std::set<std::string> &ref_names);
StlBehaviourSignature feature_behaviour(const StlMethodContext &ctx,
                                        const StlFuncFeatures &f);
StlBehaviourSignature ref_behaviour(const StlRefRow &r, StlNameCache &cache);
bool behaviour_match(const StlBehaviourSignature &target,
                     const StlBehaviourSignature &ref);
double similarity_distance(const SimSig &a, const SimSig &b);
SimSig feature_sig(const StlMethodContext &ctx, const StlFuncFeatures &f);
SimSig ref_sig(const StlMethodContext &ctx, const StlRefRow &r);

// ------------------------------------------------------------ methods
StlCandidateRows method_symbol(StlMethodContext &ctx);
StlCandidateRows method_rtti(StlMethodContext &ctx);
StlCandidateRows method_flirt(StlMethodContext &ctx);
StlCandidateRows method_bytesig(StlMethodContext &ctx);
StlCandidateRows method_string(StlMethodContext &ctx);
StlCandidateRows method_hexrays(StlMethodContext &ctx);
StlCandidateRows method_layout(StlMethodContext &ctx);
StlCandidateRows method_callgraph(StlMethodContext &ctx);
StlCandidateRows method_similarity(StlMethodContext &ctx);
StlCandidateRows run_stl_method(StlIdMethod method, StlMethodContext &ctx);

// ------------------------------------------------------------ ordering
int method_priority(StlIdMethod method);
const std::vector<StlIdMethod> &execution_method_order();
const std::vector<StlIdMethod> &fusion_method_order();
const std::vector<StlIdMethod> &callgraph_seed_method_order();

// ------------------------------------------------------------ indexes / fusion
StlRunIndexes build_stl_indexes(const std::vector<StlFuncFeatures> &features,
                                const std::vector<StlRefRow> &refs);

using StlCollapsedByMethod =
    std::array<std::vector<std::optional<StlCollapsed>>, kStlMethodCount>;

StlCollapsedByMethod collapse_stl_candidates(
    const std::vector<StlFuncFeatures> &features,
    const std::vector<StlIdMethod> &enabled,
    const std::array<StlCandidateRows, kStlMethodCount> &candidates,
    StlNameCache &names);

void append_stl_method_rows(const std::vector<StlFuncFeatures> &features,
                            const std::vector<StlIdMethod> &enabled,
                            const StlCollapsedByMethod &collapsed,
                            StlIdStats &stats, std::vector<StlIdRow> &report);

void append_stl_fused_rows(const std::vector<StlFuncFeatures> &features,
                           const std::vector<StlIdMethod> &enabled,
                           const StlCollapsedByMethod &collapsed,
                           StlIdStats &stats, std::vector<StlIdRow> &report);

}  // namespace trex::interproc::detail
