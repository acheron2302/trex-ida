#include "stl_id_detail.hpp"

#include <algorithm>
#include <cmath>
#include <set>
#include <string>
#include <vector>

namespace trex::interproc::detail {

namespace {

template <typename T>
double jaccard_sorted(const std::vector<T> &a, const std::vector<T> &b)
{
  if ( a.empty() && b.empty() )
    return 1.0;
  size_t i = 0;
  size_t j = 0;
  size_t inter = 0;
  while ( i < a.size() && j < b.size() )
  {
    if ( a[i] < b[j] )
      ++i;
    else if ( b[j] < a[i] )
      ++j;
    else
    {
      ++inter;
      ++i;
      ++j;
    }
  }
  const size_t uni = a.size() + b.size() - inter;
  return uni == 0 ? 1.0 : (double)inter / (double)uni;
}

} // namespace

// ------------------------------------------------------------------ method 7: similarity
double similarity_distance(const SimSig &a, const SimSig &b)
{
  const double d_off = 1.0 - jaccard_sorted(a.offsets, b.offsets);
  const double d_str = 1.0 - jaccard_sorted(a.strings, b.strings);
  const double d_cal = 1.0 - jaccard_sorted(a.callee_classes, b.callee_classes);
  const double d_arg = std::min(1.0, std::fabs((double)a.arg_count - (double)b.arg_count) / 4.0);
  const double d_ret =
      std::min(1.0, std::fabs((double)a.ret_width - (double)b.ret_width) / 16.0);
  const double d_caller = 1.0 - jaccard_sorted(a.caller_classes, b.caller_classes);
  return 0.35 * d_off + 0.20 * d_str + 0.20 * d_cal + 0.10 * d_arg + 0.05 * d_ret
         + 0.10 * d_caller;
}

StlCandidateRows method_similarity(StlMethodContext &ctx)
{
  StlCandidateRows out;
  if ( !ctx.refs_loaded )
    return out;
  const double max_distance = ctx.options.similarity_max_distance;
  const double margin = ctx.options.similarity_margin;

  std::vector<const StlRefRow *> rows;
  for ( const StlRefRow &r : ctx.refs )
  {
    if ( r.gt_stl && !r.gt_member.empty() && !r.name.empty() )
      rows.push_back(&r);
  }
  if ( rows.empty() )
    return out;

  std::vector<SimSig> ref_sigs;
  std::vector<double> distances;
  bool prepared = false;
  for ( size_t i = 0; i < ctx.features.size(); ++i )
  {
    const StlFuncFeatures &f = ctx.features[i];
    // Thunks are covered by callgraph inheritance; functions without string literals are
    // dominated by tiny structural getters across unrelated runtime classes, where the
    // weighted distance cannot separate an STL instantiation from a CRT lookalike.
    if ( f.thunk_like || f.strings.empty() )
      continue;
    if ( !prepared )
    {
      ref_sigs.reserve(rows.size());
      for ( const StlRefRow *r : rows )
        ref_sigs.push_back(ref_sig(ctx, *r));
      distances.resize(rows.size());
      prepared = true;
    }
    const SimSig fs = feature_sig(ctx, f);
    double best_d = 1e300;
    const StlRefRow *best = nullptr;
    for ( size_t ri = 0; ri < rows.size(); ++ri )
    {
      const double d = similarity_distance(fs, ref_sigs[ri]);
      distances[ri] = d;
      if ( d < best_d )
      {
        best_d = d;
        best = rows[ri];
      }
    }
    if ( best == nullptr || best_d > max_distance )
      continue;
    double second_d = 1e300;
    for ( size_t ri = 0; ri < rows.size(); ++ri )
    {
      const StlRefRow *r = rows[ri];
      if ( r->gt_container == best->gt_container && r->gt_member == best->gt_member )
        continue;
      if ( distances[ri] < second_d )
        second_d = distances[ri];
    }
    if ( second_d < 1e299 && second_d < best_d + margin )
      continue;

    const double conf = std::max(0.0, 1.0 - best_d);
    std::set<std::string> seen_names;
    for ( size_t ri = 0; ri < rows.size(); ++ri )
    {
      const StlRefRow *r = rows[ri];
      if ( r->gt_container != best->gt_container || r->gt_member != best->gt_member )
        continue;
      if ( std::fabs(distances[ri] - best_d) > 1e-12 )
        continue;
      if ( !seen_names.insert(r->name).second )
        continue;
      StlIdCandidate c;
      c.containers.push_back(r->gt_container);
      c.members.push_back(r->gt_member);
      c.element = r->gt_element;
      c.name = r->name;
      c.confidence = conf;
      c.evidence = "similarity distance " + std::to_string(best_d);
      out.emplace_back(i, std::move(c));
    }
  }
  return out;
}

} // namespace trex::interproc::detail
