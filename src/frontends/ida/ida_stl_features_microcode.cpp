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
#include "analysis/stl_id_util.hpp"

#include <set>
#include <string>
#include <utility>
#include <vector>

namespace trex::ida::detail {

namespace {

bool op_lvar(const mop_t &op, int &idx, int64_t &off)
{
  if ( op.t == mop_l && op.l != nullptr )
  {
    idx = op.l->idx;
    off = (int64_t)op.l->off;
    return true;
  }
  if ( op.t == mop_a && op.a != nullptr )
    return op_lvar((const mop_t &)*op.a, idx, off);
  return false;
}

bool resolve_arg0_addr(const mop_t &addr, int arg0_idx, int64_t &out_off)
{
  if ( arg0_idx < 0 )
    return false;
  int idx = -1;
  int64_t off = 0;
  if ( op_lvar(addr, idx, off) )
  {
    if ( idx == arg0_idx )
    {
      out_off = off;
      return true;
    }
    return false;
  }
  if ( addr.t == mop_d && addr.d != nullptr )
  {
    const minsn_t &sub = *addr.d;
    if ( sub.opcode == m_add || sub.opcode == m_sub )
    {
      if ( op_lvar(sub.l, idx, off) && idx == arg0_idx && sub.r.t == mop_n
        && sub.r.nnn != nullptr )
      {
        const int64_t v = (int64_t)sub.r.nnn->value;
        out_off = sub.opcode == m_add ? off + v : off - v;
        return true;
      }
      if ( sub.opcode == m_add && op_lvar(sub.r, idx, off) && idx == arg0_idx
        && sub.l.t == mop_n && sub.l.nnn != nullptr )
      {
        out_off = off + (int64_t)sub.l.nnn->value;
        return true;
      }
    }
  }
  return false;
}

void walk_lvar_offsets(const minsn_t &ins, int arg0_idx, std::set<int64_t> &out);

void walk_mop_offsets(const mop_t &op, int arg0_idx, std::set<int64_t> &out)
{
  switch ( op.t )
  {
    case mop_l:
      if ( op.l != nullptr && op.l->idx == arg0_idx && op.l->off != 0 )
        out.insert((int64_t)op.l->off);
      return;
    case mop_a:
      if ( op.a != nullptr )
        walk_mop_offsets((const mop_t &)*op.a, arg0_idx, out);
      return;
    case mop_d:
      if ( op.d != nullptr )
        walk_lvar_offsets(*op.d, arg0_idx, out);
      return;
    case mop_p:
      if ( op.pair != nullptr )
      {
        walk_mop_offsets(op.pair->lop, arg0_idx, out);
        walk_mop_offsets(op.pair->hop, arg0_idx, out);
      }
      return;
    case mop_f:
      if ( op.f != nullptr )
      {
        for ( const mop_t &arg : op.f->args )
          walk_mop_offsets(arg, arg0_idx, out);
      }
      return;
    default:
      return;
  }
}

void walk_lvar_offsets(const minsn_t &ins, int arg0_idx, std::set<int64_t> &out)
{
  if ( arg0_idx < 0 )
    return;
  walk_mop_offsets(ins.l, arg0_idx, out);
  walk_mop_offsets(ins.d, arg0_idx, out);
  walk_mop_offsets(ins.r, arg0_idx, out);
}

void collect_vtable_eas(const mop_t &op, const std::map<uint64_t, std::string> &table,
                        std::set<uint64_t> &out)
{
  switch ( op.t )
  {
    case mop_v:
      if ( table.count((uint64_t)op.g) != 0 )
        out.insert((uint64_t)op.g);
      return;
    case mop_n:
      if ( op.nnn != nullptr )
      {
        const uint64_t v = (uint64_t)op.nnn->value;
        if ( table.count(v) != 0 )
          out.insert(v);
      }
      return;
    case mop_a:
      if ( op.a != nullptr )
        collect_vtable_eas((const mop_t &)*op.a, table, out);
      return;
    case mop_d:
      if ( op.d != nullptr )
      {
        collect_vtable_eas(op.d->l, table, out);
        collect_vtable_eas(op.d->d, table, out);
        collect_vtable_eas(op.d->r, table, out);
      }
      return;
    case mop_p:
      if ( op.pair != nullptr )
      {
        collect_vtable_eas(op.pair->lop, table, out);
        collect_vtable_eas(op.pair->hop, table, out);
      }
      return;
    default:
      return;
  }
}

} // namespace

void collect_microcode_features(func_t *pfn, trex::interproc::StlFuncFeatures &f,
                                const trex::interproc::StlDbFacts &facts,
                                int &functions_failed, std::string &log_text)
{
  hexrays_failure_t hf;
  mba_t *mba = gen_microcode(mba_ranges_t(pfn), &hf, nullptr, DECOMP_WARNINGS, MMAT_LVARS);
  if ( mba == nullptr )
  {
    ++functions_failed;
    log_text += "trexida: could not generate microcode for "
                + std::to_string((unsigned long long)pfn->start_ea) + ": " + hf.desc().c_str()
                + "\n";
    return;
  }
  f.has_microcode = true;

  const int arg0_idx = mba->argidx.empty() ? -1 : mba->argidx[0];
  f.arg_count = (uint32_t)mba->argidx.size();
  for ( int ai : mba->argidx )
  {
    if ( ai >= 0 && ai < mba->vars.size() )
      f.arg_types.push_back(dstr(&mba->vars[ai].tif));
  }
  {
    uint32_t ret_width = 0;
    if ( mba->idb_type.is_func() )
    {
      const size_t rs = mba->idb_type.get_rettype().get_size();
      if ( rs != BADSIZE && rs <= 0xFFFFFFFFull )
        ret_width = (uint32_t)rs;
    }
    f.ret_width = ret_width;
  }
  {
    std::set<std::string> locals;
    for ( int i = 0; i < mba->vars.size(); ++i )
    {
      const lvar_t &v = mba->vars[i];
      if ( v.is_arg_var() )
        continue;
      const std::string t = dstr(&v.tif);
      if ( t.empty() || t == "void" )
        continue;
      if ( locals.insert(t).second )
        f.local_types.push_back(t);
    }
  }

  std::set<int64_t> arg0_offsets;
  std::set<uint64_t> arg0_forward;
  std::set<uint32_t> alloc_sizes;
  std::set<uint64_t> vtable_writes;
  std::set<uint64_t> vtable_reads;
  std::vector<std::pair<uint64_t, std::string>> typed_arg0_callees;
  std::set<std::pair<uint64_t, std::string>> typed_seen;

  for ( int bi = 0; bi < mba->qty; ++bi )
  {
    mblock_t *blk = mba->get_mblock(bi);
    if ( blk == nullptr )
      continue;
    for ( minsn_t *mi = blk->head; mi != nullptr; mi = mi->next )
    {
      const minsn_t &ins = *mi;
      if ( ins.opcode == m_ldx )
      {
        int64_t off = 0;
        if ( resolve_arg0_addr(ins.r, arg0_idx, off) )
          arg0_offsets.insert(off);
        std::set<uint64_t> ves;
        collect_vtable_eas(ins.r, facts.vtable_class, ves);
        vtable_reads.insert(ves.begin(), ves.end());
      }
      else if ( ins.opcode == m_stx )
      {
        int64_t off = 0;
        const bool addr_arg0 = resolve_arg0_addr(ins.d, arg0_idx, off);
        if ( addr_arg0 )
          arg0_offsets.insert(off);
        std::set<uint64_t> ves;
        collect_vtable_eas(ins.l, facts.vtable_class, ves);
        if ( addr_arg0 && off == 0 )
          vtable_writes.insert(ves.begin(), ves.end());
      }

      if ( ins.opcode == m_call && ins.d.t == mop_f && ins.d.f != nullptr )
      {
        const mcallinfo_t &ci = *ins.d.f;
        if ( ci.callee != BADADDR && !ci.args.empty() )
        {
          int lidx = -1;
          int64_t loff = 0;
          if ( op_lvar(ci.args[0], lidx, loff) && lidx >= 0 && lidx < mba->vars.size() )
          {
            const std::string t = dstr(&mba->vars[lidx].tif);
            const std::string container = trex::interproc::stl_container_from_type(t);
            if ( !container.empty() )
            {
              const std::pair<uint64_t, std::string> key((uint64_t)ci.callee, container);
              if ( typed_seen.insert(key).second )
                typed_arg0_callees.push_back(key);
            }
            if ( arg0_idx >= 0 && lidx == arg0_idx && loff == 0 )
              arg0_forward.insert((uint64_t)ci.callee);
          }
          if ( ci.args[0].t == mop_n && ci.args[0].nnn != nullptr )
          {
            const std::string cname =
                trex::interproc::stl_strip_import_prefix(func_name_at(ci.callee));
            if ( cname == "??2@YAPEAX_K@Z" || cname == "??2@YAPEAX_K@PEAX@Z"
              || cname == "malloc" || cname == "calloc" || cname == "_malloc_base" )
            {
              const uint64_t sz = ci.args[0].nnn->value;
              if ( sz <= 0xFFFFFFFFull )
                alloc_sizes.insert((uint32_t)sz);
            }
          }
        }
      }
      walk_lvar_offsets(ins, arg0_idx, arg0_offsets);
    }
  }

  f.arg0_offsets.assign(arg0_offsets.begin(), arg0_offsets.end());
  f.arg0_forward.assign(arg0_forward.begin(), arg0_forward.end());
  f.alloc_sizes.assign(alloc_sizes.begin(), alloc_sizes.end());
  f.vtable_writes.assign(vtable_writes.begin(), vtable_writes.end());
  f.vtable_reads.assign(vtable_reads.begin(), vtable_reads.end());
  f.typed_arg0_callees = std::move(typed_arg0_callees);

  delete mba;
}

} // namespace trex::ida::detail
