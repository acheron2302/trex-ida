#include "stl_id_detail.hpp"

namespace trex::interproc::detail {

// ------------------------------------------------------------------ method 8: symbol
StlCandidateRows method_symbol(StlMethodContext &ctx)
{
  StlCandidateRows out;
  for ( size_t i = 0; i < ctx.features.size(); ++i )
  {
    const StlFuncFeatures &f = ctx.features[i];
    if ( f.auto_name )
      continue;
    const StlNameInfo info = ctx.names.parse(f.name);
    if ( info.is_stl )
    {
      if ( info.member == "operator new" || info.member == "operator delete" )
      {
        remember_known_class(ctx, f.ea, info.member);
        continue;
      }
      if ( f.is_libfunc )
        continue;
      if ( !info.member.empty() )
      {
        StlIdCandidate c;
        if ( !info.container.empty() )
          c.containers.push_back(info.container);
        c.members.push_back(info.member);
        c.element = info.element;
        c.name = f.name;
        c.confidence = 1.0;
        c.evidence = "existing symbol";
        out.emplace_back(i, std::move(c));
      }
      continue;
    }
    const std::string tok = known_token_for_name(f.name);
    if ( !tok.empty() )
      remember_known_class(ctx, f.ea, tok);
  }
  return out;
}

} // namespace trex::interproc::detail
