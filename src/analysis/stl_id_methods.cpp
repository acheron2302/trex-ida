#include "stl_id_detail.hpp"

namespace trex::interproc::detail {

StlCandidateRows run_stl_method(StlIdMethod method, StlMethodContext &ctx) {
  switch (method) {
    case StlIdMethod::Flirt:
      return method_flirt(ctx);
    case StlIdMethod::ByteSignature:
      return method_bytesig(ctx);
    case StlIdMethod::StringAnchor:
      return method_string(ctx);
    case StlIdMethod::HexraysType:
      return method_hexrays(ctx);
    case StlIdMethod::LayoutShape:
      return method_layout(ctx);
    case StlIdMethod::CallGraph:
      return method_callgraph(ctx);
    case StlIdMethod::Similarity:
      return method_similarity(ctx);
    case StlIdMethod::Symbol:
      return method_symbol(ctx);
    case StlIdMethod::Rtti:
      return method_rtti(ctx);
    default:
      return {};
  }
}

}  // namespace trex::interproc::detail
