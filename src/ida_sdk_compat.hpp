#pragma once

// Compatibility layer over the IDA SDK APIs whose spelling changed in SDK 9.4, so the plugin
// builds against every SDK minor it supports (9.2 … 9.5).
//
// SDK 9.4 added segment_info_t / get_segment_info() / get_segment_info_by_num() /
// set_func_cmt_ea() and marked segment_t / getseg() / getnseg() / set_func_cmt() deprecated.
// The 9.4 spellings do not exist in 9.2/9.3, so both sides are kept behind one guard.
//
// Include after the IDA SDK headers (and after <ida_sdk_macros.hpp>, which undefines the SDK's
// poisoned libc macros); this header pulls in SDK headers only, never standard ones.

#include <ida.hpp>
#include <funcs.hpp>
#include <segment.hpp>

namespace trex::ida {

/// The subset of a segment the STL feature collectors read.
struct SegFacts {
  ea_t start_ea = BADADDR;
  ea_t end_ea = BADADDR;
  uchar type = 0;  ///< \ref SEG_
  uchar perm = 0;  ///< \ref SEGPERM_
};

/// Fill `out` from the segment that owns `ea`. False when no segment owns it.
inline bool seg_facts_at(ea_t ea, SegFacts &out) {
#if defined(IDA_SDK_VERSION) && IDA_SDK_VERSION >= 940
  segment_info_t si;
  if (!get_segment_info(&si, ea, 0)) return false;
  out.start_ea = si.start_ea;
  out.end_ea = si.end_ea;
  out.type = si.get_type();
  out.perm = si.get_perm();
  return true;
#else
  const segment_t *s = getseg(ea);
  if (s == nullptr) return false;
  out.start_ea = s->start_ea;
  out.end_ea = s->end_ea;
  out.type = s->type;
  out.perm = s->perm;
  return true;
#endif
}

/// Fill `out` from segment number `n` (0..get_segm_qty()-1). False when there is no such segment.
inline bool seg_facts_by_num(int n, SegFacts &out) {
#if defined(IDA_SDK_VERSION) && IDA_SDK_VERSION >= 940
  segment_info_t si;
  if (!get_segment_info_by_num(&si, n, 0)) return false;
  out.start_ea = si.start_ea;
  out.end_ea = si.end_ea;
  out.type = si.get_type();
  out.perm = si.get_perm();
  return true;
#else
  const segment_t *s = getnseg(n);
  if (s == nullptr) return false;
  out.start_ea = s->start_ea;
  out.end_ea = s->end_ea;
  out.type = s->type;
  out.perm = s->perm;
  return true;
#endif
}

/// Set a function comment at any address inside a function chunk. False when no function owns `ea`.
inline bool set_func_cmt_at(ea_t ea, const char *cmt, bool repeatable) {
#if defined(IDA_SDK_VERSION) && IDA_SDK_VERSION >= 940
  return set_func_cmt_ea(ea, cmt, repeatable);
#else
  const func_t *pfn = get_func(ea);
  return pfn != nullptr && set_func_cmt(pfn, cmt, repeatable);
#endif
}

}  // namespace trex::ida
