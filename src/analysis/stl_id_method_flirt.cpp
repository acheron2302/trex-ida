#include "stl_id_detail.hpp"
#include "stl_id_util.hpp"

#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace trex::interproc::detail {

namespace {
constexpr uint32_t kMinBytesigSize = 16;
} // namespace

// ------------------------------------------------------------------ method 1: flirt
StlCandidateRows method_flirt(StlMethodContext &ctx)
{
  StlCandidateRows out;
  // Without the reference rows there is nothing to disambiguate FLAIR's short/ICF matches
  // against; precision-first means FLIRT stays silent rather than trusting the raw signature.
  if ( !ctx.refs_loaded )
    return out;
  for ( size_t i = 0; i < ctx.features.size(); ++i )
  {
    const StlFuncFeatures &f = ctx.features[i];
    if ( !f.named_by_flirt )
      continue;
    const StlNameInfo info = ctx.names.parse(f.name);
    if ( !info.is_stl || info.member.empty() )
      continue;
    StlIdCandidate c;
    if ( !info.container.empty() )
      c.containers.push_back(info.container);
    c.members.push_back(info.member);
    c.element = info.element;
    c.name = f.name;
    c.confidence = 1.0;
    c.evidence = "flirt signature";

    {
      // FLAIR matches short bodies and ICF-identical templates across unrelated classes. Keep
      // a FLIRT name only when the reference bytes confirm the same container/member uniquely.
      if ( f.size < kMinBytesigSize || f.thunk_like || f.bytes.empty() )
        continue;
      const auto bucket = ctx.indexes.refs_by_size.find(f.size);
      if ( bucket == ctx.indexes.refs_by_size.end() )
        continue;
      std::set<std::string> target_names;
      for ( const StlCallee &callee : f.callees )
      {
        if ( !callee.name.empty() )
          target_names.insert(stl_strip_import_prefix(callee.name));
      }
      std::map<std::pair<std::string, std::string>, std::vector<const StlRefRow *>> groups;
      for ( const StlRefEntry &entry : bucket->second )
      {
        const StlRefRow &r = *entry.row;
        if ( !r.gt_stl || r.gt_member.empty() || r.bytes.empty() || r.thunk_like
          || r.name.empty() || r.size < kMinBytesigSize )
          continue;
        uint32_t mismatches = 0;
        if ( !bytes_match(f, r, 0, mismatches)
          || !callee_check(target_names, ctx.indexes.ref_callee_names[entry.index]) )
          continue;
        groups[{ r.gt_container, r.gt_member }].push_back(&r);
      }
      if ( groups.size() != 1 )
        continue;
      const auto &group = groups.begin()->first;
      if ( group.first != info.container || group.second != info.member )
        continue;
      const StlRefRow *chosen = nullptr;
      for ( const StlRefRow *r : groups.begin()->second )
      {
        if ( r->name == f.name )
        {
          chosen = r;
          break;
        }
      }
      if ( chosen == nullptr )
      {
        for ( const StlRefRow *r : groups.begin()->second )
        {
          const StlNameInfo ri = ctx.names.parse(r->name);
          if ( ri.element == info.element )
          {
            chosen = r;
            break;
          }
        }
      }
      if ( chosen == nullptr )
      {
        chosen = groups.begin()->second.front();
        c.evidence = "flirt signature (byte-verified, element-unverified)";
      }
      else
      {
        c.evidence = "flirt signature (byte-verified)";
      }
      c.containers.clear();
      if ( !chosen->gt_container.empty() )
        c.containers.push_back(chosen->gt_container);
      c.members.assign(1, chosen->gt_member);
      c.element = chosen->gt_element;
      c.name = chosen->name;
    }
    out.emplace_back(i, std::move(c));
  }
  return out;
}

} // namespace trex::interproc::detail
