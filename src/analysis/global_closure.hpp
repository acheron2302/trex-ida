#pragma once

// Global layout closure - an opt-in pass over the whole direct-call graph.
//
// Pairwise propagation joins a caller argument with the callee parameter it is handed to, but a
// field seen at offset 8 in one function and offset 16 in another stays split unless some call
// chain directly joins the two variables. This pass builds the REF/DEREF graph those chains
// imply, traverses it with a bounded stack of pending field offsets, and merges the type indices
// that meet with an empty offset stack. Joins go through `join_layout_aware`, so partial field
// layouts from both sides survive and overlapping layouts are rejected.

#pragma once

#include <cstddef>
#include <vector>

#include <trex/il.hpp>
#include <trex/structural.hpp>

#include "analysis/interproc.hpp"

namespace trex {
class CoLocated;
}

namespace trex::interproc {

/// Walk the REF/DEREF graph induced by `interfaces`/`sites` and the co-location constraints in
/// `colocated`, merging layout-compatible classes in `types`. Direct calls and constant-offset
/// dereferences only; non-constant offsets and indirect calls are intentionally out of scope.
void run_global_closure(StructuralTypes &types,
                        const std::vector<FunctionInterface> &interfaces,
                        const std::vector<CallSite> &sites,
                        const CoLocated &colocated,
                        size_t pointer_size,
                        bool aggregate_sites,
                        ClosureStats &stats);

} // namespace trex::interproc
