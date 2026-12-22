#include "stl_id_detail.hpp"
#include "stl_prior.hpp"

#include <algorithm>
#include <cstdint>
#include <set>
#include <string>
#include <vector>

namespace trex::interproc::detail {

namespace {

bool alloc_size_contains(const std::vector<uint32_t> &sizes, uint32_t wanted)
{
  return std::find(sizes.begin(), sizes.end(), wanted) != sizes.end();
}

} // namespace

// ------------------------------------------------------------------ method 5: layout
StlCandidateRows method_layout(StlMethodContext &ctx)
{
  StlCandidateRows out;
  const std::vector<StlLayout> &layouts = stl_layouts();
  std::vector<std::set<int64_t>> layout_offsets;
  layout_offsets.reserve(layouts.size());
  for ( const StlLayout &layout : layouts )
  {
    std::set<int64_t> field_offsets;
    for ( const StlField &field : layout.fields )
      field_offsets.insert((int64_t)field.offset);
    layout_offsets.push_back(std::move(field_offsets));
  }

  for ( size_t i = 0; i < ctx.features.size(); ++i )
  {
    const StlFuncFeatures &f = ctx.features[i];
    if ( f.arg0_offsets.empty() )
      continue;
    const std::set<int64_t> offsets(f.arg0_offsets.begin(), f.arg0_offsets.end());

    std::vector<const StlLayout *> qualified;
    for ( size_t li = 0; li < layouts.size(); ++li )
    {
      const StlLayout &layout = layouts[li];
      const std::set<int64_t> &field_offsets = layout_offsets[li];
      int covered = 0;
      bool outside = false;
      for ( int64_t off : offsets )
      {
        if ( field_offsets.count(off) != 0 )
          ++covered;
        else
        {
          outside = true;
          break;
        }
      }
      if ( outside || covered < 2 )
        continue;
      bool alloc_ok = alloc_size_contains(f.alloc_sizes, layout.size);
      if ( !alloc_ok )
      {
        const auto callers = ctx.indexes.feature_callers.find(f.ea);
        if ( callers != ctx.indexes.feature_callers.end() )
        {
          for ( uint64_t caller_ea : callers->second )
          {
            if ( const StlFuncFeatures *cf = feature_by_ea(ctx, caller_ea) )
            {
              if ( alloc_size_contains(cf->alloc_sizes, layout.size) )
              {
                alloc_ok = true;
                break;
              }
            }
          }
        }
      }
      if ( !alloc_ok )
        continue;
      qualified.push_back(&layout);
    }
    if ( qualified.size() != 1 )
      continue; // shared layouts (map/set/list) stay ambiguous
    StlIdCandidate c;
    c.containers.push_back(qualified[0]->container);
    c.confidence = 0.6;
    c.evidence = "layout offsets with matching allocation size";
    out.emplace_back(i, std::move(c));
  }
  return out;
}

} // namespace trex::interproc::detail
