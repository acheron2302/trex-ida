#include <ida.hpp>
#include <funcs.hpp>
#include <hexrays.hpp>
#include <bytes.hpp>
#include <name.hpp>
#include <nalt.hpp>
#include <segment.hpp>
#include <ua.hpp>
#include <xref.hpp>
#include <ida_sdk_macros.hpp>

#include "ida_stl_features_internal.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace trex::ida {

namespace detail {

std::string func_name_at(ea_t ea)
{
  qstring name;
  if ( get_func_name(&name, ea) > 0 )
    return name.c_str();
  return "";
}

} // namespace detail

using detail::func_name_at;

namespace {

using trex::interproc::StlCallee;
using trex::interproc::StlDbFacts;
using trex::interproc::StlFuncFeatures;
using trex::interproc::StlIdRow;

std::string lower_copy(std::string s)
{
  for ( char &c : s )
    c = (char)std::tolower((unsigned char)c);
  return s;
}

bool segment_info_at(ea_t ea, segment_info_t &out)
{
  return get_segment_info(&out, ea, 0);
}

struct SegmentRanges
{
  std::vector<std::pair<ea_t, ea_t>> ranges;

  void load()
  {
    ranges.clear();
    const int qty = get_segm_qty();
    for ( int i = 0; i < qty; ++i )
    {
      segment_info_t si;
      if ( get_segment_info_by_num(&si, i, 0) && si.end_ea > si.start_ea )
        ranges.emplace_back(si.start_ea, si.end_ea);
    }
  }

  bool contains(uval_t v) const
  {
    const ea_t ea = (ea_t)v;
    for ( const auto &r : ranges )
    {
      if ( ea >= r.first && ea < r.second )
        return true;
    }
    return false;
  }
};

std::string operand_reg_name(const op_t &op)
{
  qstring name;
  if ( get_reg_name(&name, op.reg, 8, -1) > 0 )
    return name.c_str();
  return "";
}

void mask_bytes(std::vector<uint8_t> &mask, int64_t offset, size_t len)
{
  for ( size_t i = 0; i < len; ++i )
  {
    const int64_t at = offset + (int64_t)i;
    if ( at >= 0 && (size_t)at < mask.size() )
      mask[(size_t)at] = 0;
  }
}

/// Mask the bytes of an operand that are variant (an address, a relocated immediate, a RIP
/// displacement).
void mask_operand(const insn_t &insn, const op_t &op, ea_t func_start, std::vector<uint8_t> &mask,
                  const SegmentRanges &segments)
{
  if ( op.offb == 0 )
    return;
  bool should_mask = false;
  switch ( op.type )
  {
    case o_near:
    case o_far:
    case o_mem:
      if ( op.addr != BADADDR )
        should_mask = true;
      break;
    case o_imm:
      if ( segments.contains(op.value) )
        should_mask = true;
      break;
    case o_displ:
      if ( segments.contains((uval_t)op.addr) )
        should_mask = true;
      else
      {
        const std::string reg = lower_copy(operand_reg_name(op));
        if ( reg == "rip" || reg == "eip" )
          should_mask = true;
      }
      break;
    default:
      break;
  }
  if ( !should_mask )
    return;
  size_t sz = get_dtype_size(op.dtype);
  if ( sz == 0 )
    sz = 4;
  mask_bytes(mask, (int64_t)(insn.ea - func_start) + (int64_t)op.offb, sz);
}

/// Mask the four bytes after an E8/E9 rel32 or 0F 8x rel32 opcode even when IDA created no
/// reference for it.
void mask_rel32_opcode(ea_t func_start, ea_t insn_ea, const std::vector<uint8_t> &bytes,
                       std::vector<uint8_t> &mask)
{
  const int64_t off = (int64_t)(insn_ea - func_start);
  if ( off < 0 || (size_t)off >= bytes.size() )
    return;
  const uint8_t b0 = bytes[(size_t)off];
  if ( b0 == 0xE8 || b0 == 0xE9 )
  {
    mask_bytes(mask, off + 1, 4);
    return;
  }
  if ( b0 == 0x0F && (size_t)off + 1 < bytes.size() )
  {
    const uint8_t b1 = bytes[(size_t)off + 1];
    if ( (b1 & 0xF0) == 0x80 )
      mask_bytes(mask, off + 2, 4);
  }
}

} // namespace

StlFeatureResult collect_stl_features(const std::vector<func_t *> &functions,
                                      const StlFeatureOptions &options)
{
  StlFeatureResult result;
  if ( options.parse_rtti )
    detail::collect_rtti_facts(result.facts);

  const std::map<ea_t, std::string> flirt_names = detail::apply_flirt(functions, options,
                                                                      result.flirt_applied,
                                                                      result.log_text);

  SegmentRanges segments;
  segments.load();

  size_t processed = 0;
  for ( func_t *pfn : functions )
  {
    if ( (++processed % 1000) == 0 )
      msg("[trexida] stl_id: collecting features %d/%d\n", (int)processed,
          (int)functions.size());
    StlFuncFeatures f;
    f.ea = (uint64_t)pfn->start_ea;
    f.name = func_name_at(pfn->start_ea);
    {
      const flags64_t name_flags = get_full_flags(pfn->start_ea);
      f.auto_name = has_auto_name(name_flags) || has_dummy_name(name_flags);
    }
    f.is_libfunc = (pfn->flags & FUNC_LIB) != 0;
    {
      segment_info_t si;
      f.is_import = segment_info_at(pfn->start_ea, si) && si.get_type() == SEG_XTRN;
    }
    const auto flirt_it = flirt_names.find(pfn->start_ea);
    if ( flirt_it != flirt_names.end() )
    {
      f.name = flirt_it->second;
      f.named_by_flirt = true;
    }

    const uint64_t size = (uint64_t)(pfn->end_ea - pfn->start_ea);
    f.size = size > 0xFFFFFFFFull ? 0xFFFFFFFFu : (uint32_t)size;
    if ( size > 0 && size <= options.max_signature_bytes )
    {
      std::vector<uint8_t> bytes((size_t)size);
      const ssize_t got = get_bytes(bytes.data(), (ssize_t)bytes.size(), pfn->start_ea);
      if ( got == (ssize_t)bytes.size() )
      {
        f.bytes = std::move(bytes);
        f.mask.assign(f.bytes.size(), 1);
      }
    }

    std::map<uint64_t, std::string> callees;
    std::set<uint64_t> data_refs;
    std::set<std::string> strings;

    func_item_iterator_t it(pfn);
    bool all_thunk_mnemonics = f.size <= 128;
    bool any_insn = false;
    int transfer_insns = 0;
    const bool need_decode = !f.bytes.empty() || all_thunk_mnemonics;
    for ( bool ok = it.first(); ok; ok = it.next_head() )
    {
      const ea_t cur = it.current();
      any_insn = true;
      if ( need_decode )
      {
        insn_t insn;
        const int decoded = decode_insn(&insn, cur);
        if ( decoded > 0 )
        {
          if ( !f.bytes.empty() )
          {
            for ( int oi = 0; oi < UA_MAXOP; ++oi )
            {
              const op_t &op = insn.ops[oi];
              if ( op.type == o_void )
                break;
              mask_operand(insn, op, pfn->start_ea, f.mask, segments);
            }
            mask_rel32_opcode(pfn->start_ea, cur, f.bytes, f.mask);
          }
          if ( all_thunk_mnemonics )
          {
            qstring mnem;
            if ( print_insn_mnem(&mnem, cur) > 0 )
            {
              const std::string m = lower_copy(mnem.c_str());
              if ( m != "jmp" && m != "mov" && m != "push" && m != "pop" && m != "call" )
                all_thunk_mnemonics = false;
            }
            else
            {
              all_thunk_mnemonics = false;
            }
          }
        }
        else
        {
          all_thunk_mnemonics = false;
        }
      }

      bool transferred = false;
      for ( ea_t ref = get_first_fcref_from(cur); ref != BADADDR;
            ref = get_next_fcref_from(cur, ref) )
      {
        if ( ref == pfn->start_ea )
          continue;
        func_t *callee = get_func(ref);
        if ( callee != nullptr && callee->start_ea == ref && callee->size() > 0 )
        {
          transferred = true;
          callees[(uint64_t)ref] = func_name_at(ref);
        }
      }
      if ( transferred )
        ++transfer_insns;

      for ( ea_t ref = get_first_dref_from(cur); ref != BADADDR;
            ref = get_next_dref_from(cur, ref) )
      {
        if ( is_strlit(get_flags(ref)) )
        {
          qstring text;
          if ( get_strlit_contents(&text, ref, (size_t)-1, STRTYPE_C) >= 0
            && !text.empty() )
            strings.insert(text.c_str());
          else
            data_refs.insert((uint64_t)ref);
        }
        else
        {
          data_refs.insert((uint64_t)ref);
        }
      }
    }

    f.thunk_like = any_insn && f.size <= 128 && all_thunk_mnemonics && transfer_insns <= 1
                   && !callees.empty();
    for ( const auto &kv : callees )
      f.callees.push_back(StlCallee{ kv.first, kv.second });
    if ( f.thunk_like && !f.is_libfunc && f.callees.size() == 1 )
    {
      func_t *target = get_func((ea_t)f.callees[0].ea);
      if ( target != nullptr && (target->flags & FUNC_LIB) != 0 )
        f.is_libfunc = true;
    }
    f.data_refs.assign(data_refs.begin(), data_refs.end());
    f.strings.assign(strings.begin(), strings.end());

    if ( options.with_microcode )
      detail::collect_microcode_features(pfn, f, result.facts, result.functions_failed,
                                         result.log_text);

    result.features.push_back(std::move(f));
  }
  return result;
}

} // namespace trex::ida
