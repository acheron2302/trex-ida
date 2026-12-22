#include "stl_id_detail.hpp"
#include "stl_id_util.hpp"

#include <set>
#include <string>

namespace trex::interproc::detail {

// ------------------------------------------------------------------ method 9: rtti
StlCandidateRows method_rtti(StlMethodContext &ctx)
{
  StlCandidateRows out;
  for ( size_t i = 0; i < ctx.features.size(); ++i )
  {
    const StlFuncFeatures &f = ctx.features[i];
    std::set<std::string> writes;
    std::set<std::string> reads;
    for ( uint64_t ea : f.vtable_writes )
    {
      const auto it = ctx.facts.vtable_class.find(ea);
      if ( it != ctx.facts.vtable_class.end() )
        writes.insert(it->second);
    }
    for ( uint64_t ea : f.vtable_reads )
    {
      const auto it = ctx.facts.vtable_class.find(ea);
      if ( it != ctx.facts.vtable_class.end() )
        reads.insert(it->second);
    }

    if ( !destructor_like(ctx, f) && writes.size() == 1 )
    {
      StlIdCandidate cand;
      cand.containers.push_back(*writes.begin());
      cand.confidence = 0.7;
      cand.evidence = "rtti vtable write";
      out.emplace_back(i, std::move(cand));
    }
    if ( reads.size() == 1 )
    {
      StlIdCandidate cand;
      cand.containers.push_back(*reads.begin());
      cand.confidence = 0.7;
      cand.evidence = "rtti vtable read";
      out.emplace_back(i, std::move(cand));
    }

    // A small function that constructs std::length_error / out_of_range / bad_alloc and calls a
    // throw helper is the corresponding `_X*` helper.
    std::set<std::string> constructed = writes;
    bool throw_helper = false;
    for ( const StlCallee &c : f.callees )
    {
      const StlNameInfo ci = ctx.names.parse(c.name);
      if ( ci.is_stl && ci.member == "ctor" && !ci.container.empty() )
        constructed.insert(ci.container);
      const std::string stripped = stl_strip_import_prefix(c.name);
      if ( stripped.find("Throw") != std::string::npos
        || stripped.find("CxxThrowException") != std::string::npos )
        throw_helper = true;
      const auto kc = ctx.facts.known_class.find(c.ea);
      if ( kc != ctx.facts.known_class.end() && kc->second == "_CxxThrowException" )
        throw_helper = true;
    }
    if ( f.size <= 512 && throw_helper )
    {
      if ( constructed.count("length_error") != 0 )
        remember_known_class(ctx, f.ea, "_Xlength_error");
      else if ( constructed.count("out_of_range") != 0 )
        remember_known_class(ctx, f.ea, "_Xout_of_range");
      else if ( constructed.count("bad_alloc") != 0 )
        remember_known_class(ctx, f.ea, "_Xbad_alloc");
    }
  }
  return out;
}

} // namespace trex::interproc::detail
