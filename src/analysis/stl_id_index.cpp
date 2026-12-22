#include "stl_id_detail.hpp"
#include "stl_id_util.hpp"

#include <set>

namespace trex::interproc::detail {

StlRunIndexes build_stl_indexes(const std::vector<StlFuncFeatures> &features,
                                const std::vector<StlRefRow> &refs)
{
  StlRunIndexes indexes;
  for ( size_t i = 0; i < features.size(); ++i )
    indexes.feature_index[features[i].ea] = i;
  for ( const StlFuncFeatures &f : features )
  {
    std::set<uint64_t> seen;
    for ( const StlCallee &c : f.callees )
    {
      if ( c.ea != 0 && seen.insert(c.ea).second )
        indexes.feature_callers[c.ea].push_back(f.ea);
    }
  }

  indexes.ref_callee_names.resize(refs.size());
  for ( size_t i = 0; i < refs.size(); ++i )
  {
    const StlRefRow &r = refs[i];
    const StlRefEntry entry{ &r, i };
    indexes.refs_by_size[r.size].push_back(entry);
    indexes.refs_by_container[r.gt_container].push_back(entry);
    indexes.refs_by_ea[r.ea] = entry;

    std::set<uint64_t> seen;
    for ( const StlCallee &c : r.callees )
    {
      if ( c.ea != 0 && seen.insert(c.ea).second )
        indexes.ref_callers[c.ea].push_back(r.ea);
      if ( !c.name.empty() )
        indexes.ref_callee_names[i].insert(stl_strip_import_prefix(c.name));
    }
  }
  return indexes;
}

} // namespace trex::interproc::detail
