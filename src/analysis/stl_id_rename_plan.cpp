#include "analysis/stl_id.hpp"
#include "analysis/stl_id_detail.hpp"

#include <algorithm>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace trex::interproc {

namespace {

/// Rank of a canonical method name in the fusion priority order; unknown names sort last.
int method_rank(const std::string &name)
{
  const std::vector<StlIdMethod> &order = detail::fusion_method_order();
  for ( size_t i = 0; i < order.size(); ++i )
  {
    if ( name == stl_id_method_name(order[i]) )
      return (int)i;
  }
  return 1000;
}

} // namespace

std::vector<StlRenameDecision> plan_stl_renames(const std::vector<StlIdRow> &rows,
                                                bool include_method_rows)
{
  std::vector<uint64_t> ea_order;
  std::set<uint64_t> seen;
  std::map<uint64_t, const StlIdRow *> fused_by_ea;
  std::map<uint64_t, std::vector<const StlIdRow *>> method_by_ea;

  for ( const StlIdRow &row : rows )
  {
    if ( row.ea == 0 )
      continue;
    if ( seen.insert(row.ea).second )
      ea_order.push_back(row.ea);
    if ( row.method == "fused" )
    {
      if ( fused_by_ea.find(row.ea) == fused_by_ea.end() )
        fused_by_ea[row.ea] = &row;
    }
    else
    {
      method_by_ea[row.ea].push_back(&row);
    }
  }

  std::vector<StlRenameDecision> decisions;
  for ( uint64_t ea : ea_order )
  {
    const auto fused_it = fused_by_ea.find(ea);
    const StlIdRow *fused = fused_it != fused_by_ea.end() ? fused_it->second : nullptr;

    if ( fused != nullptr && !fused->name.empty() )
    {
      StlRenameDecision decision;
      decision.ea = ea;
      decision.func = fused->func;
      decision.name = fused->name;
      decision.source_method = "fused";
      decision.container = fused->container;
      decision.member = fused->member;
      decision.confidence = fused->confidence;
      decision.applied = fused->applied;
      decision.conflict = false;
      decisions.push_back(decision);
      continue;
    }

    if ( !include_method_rows )
      continue;

    const auto method_it = method_by_ea.find(ea);
    if ( method_it == method_by_ea.end() )
      continue;

    std::vector<std::string> distinct_names;
    for ( const StlIdRow *row : method_it->second )
    {
      if ( row->name.empty() )
        continue;
      if ( std::find(distinct_names.begin(), distinct_names.end(), row->name)
        == distinct_names.end() )
        distinct_names.push_back(row->name);
    }
    if ( distinct_names.empty() )
      continue;

    if ( distinct_names.size() > 1 )
    {
      StlRenameDecision decision;
      decision.ea = ea;
      decision.func =
          fused != nullptr ? fused->func : method_it->second.front()->func;
      decision.conflict = true;
      decisions.push_back(decision);
      continue;
    }

    const std::string &name = distinct_names.front();
    const StlIdRow *winner = nullptr;
    int best_rank = 0;
    for ( const StlIdRow *row : method_it->second )
    {
      if ( row->name != name )
        continue;
      const int rank = method_rank(row->method);
      if ( winner == nullptr || rank < best_rank )
      {
        winner = row;
        best_rank = rank;
      }
    }

    StlRenameDecision decision;
    decision.ea = ea;
    decision.func = winner->func;
    decision.name = name;
    StlIdMethod parsed = StlIdMethod::Count;
    decision.source_method = stl_id_method_from_name(winner->method, parsed)
                                 ? stl_id_method_name(parsed)
                                 : winner->method;
    decision.container = winner->container;
    decision.member = winner->member;
    decision.confidence = winner->confidence;
    decision.applied = true;
    decision.conflict = false;
    decisions.push_back(decision);
  }

  return decisions;
}

} // namespace trex::interproc
