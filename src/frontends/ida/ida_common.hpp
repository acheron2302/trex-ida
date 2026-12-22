#pragma once

#include <funcs.hpp>
#include <xref.hpp>
#include <ida.hpp>

namespace trex::ida {

/// Does the code reference at `ea` name a function outside `fn` that the
/// call-graph walk should descend into?
///
/// A `call` targets the callee's entry, and so does a *tail call* -- a `jmp` to
/// another function's entry, which is how a compiler ends a function and how
/// the CRT hands control to the next stage
/// (`start` tail-jumps to `__scrt_common_main_seh`, which is in turn how `main`
/// is reached). An `is_call_insn` test misses every tail call and truncates the
/// walk to the root's direct calls.
///
/// The reference itself is a better discriminator than the mnemonic: a callee's
/// entry resolves to a function that *starts* there and is not `fn`, whereas a
/// loop back-edge or a switch case resolves to an interior address of `fn` and
/// is rejected. That also keeps the walk working on IDPs whose mnemonics we
/// would otherwise have to enumerate.
inline bool transfers_to_other_function(ea_t ea, const func_t *fn) {
  for (ea_t ref = get_first_fcref_from(ea); ref != BADADDR;
       ref = get_next_fcref_from(ea, ref)) {
    const func_t *callee = get_func(ref);
    if (callee != nullptr && callee->start_ea == ref &&
        callee->start_ea != fn->start_ea)
      return true;
  }
  return false;
}

}  // namespace trex::ida
