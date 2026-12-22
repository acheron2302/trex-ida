#include "stl_id_detail.hpp"
#include "stl_id_util.hpp"
#include "stl_prior.hpp"

#include <algorithm>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace trex::interproc::detail {

namespace {

// ------------------------------------------------------------------ method 6: callgraph
bool is_cleanup_name(const std::string &name, const StlNameCache &names)
{
  const std::string s = stl_strip_import_prefix(name);
  if ( s == "free" || s == "_free_base" )
    return true;
  const StlNameInfo info = names.parse(name);
  if ( !info.is_stl )
    return false;
  if ( info.member == "dtor" || info.member == "operator delete" )
    return true;
  return info.member.find("_Tidy") != std::string::npos;
}

} // namespace

StlCandidateRows method_callgraph(StlMethodContext &ctx)
{
  StlCandidateRows out;
  std::map<uint64_t, KnState> known;
  if ( ctx.known != nullptr )
  {
    for ( const auto &kv : *ctx.known )
      seed_state(known[kv.first], kv.second);
  }
  // Existing non-auto names are always usable as the "callee already named" seeds.
  for ( const StlFuncFeatures &f : ctx.features )
  {
    if ( f.auto_name || f.is_libfunc || f.name.empty() )
      continue;
    const StlNameInfo info = ctx.names.parse(f.name);
    if ( info.is_stl && !info.member.empty() )
    {
      KnState &ks = known[f.ea];
      if ( ks.name.empty() )
      {
        ks.name = f.name;
        ks.element = info.element;
        if ( !info.container.empty() )
          ks.add_container(info.container);
        ks.add_member(info.member);
        ks.confidence = 1.0;
        ks.evidence = "existing symbol";
      }
    }
  }

  auto lookup_state = [&](uint64_t ea) -> KnState {
    const auto it = known.find(ea);
    if ( it != known.end() && !it->second.name.empty() )
      return it->second;
    KnState ks;
    if ( const StlFuncFeatures *cf = feature_by_ea(ctx, ea) )
    {
      if ( !cf->auto_name && !cf->is_libfunc && !cf->name.empty() )
      {
        const StlNameInfo info = ctx.names.parse(cf->name);
        if ( info.is_stl && !info.member.empty() )
        {
          ks.name = cf->name;
          ks.element = info.element;
          if ( !info.container.empty() )
            ks.add_container(info.container);
          ks.add_member(info.member);
        }
      }
    }
    return ks;
  };

  std::set<uint64_t> cleanup;
  for ( const StlFuncFeatures &f : ctx.features )
  {
    if ( !f.is_libfunc && is_cleanup_name(f.name, ctx.names) )
      cleanup.insert(f.ea);
  }
  for ( const auto &kv : known )
  {
    if ( is_cleanup_name(kv.second.name, ctx.names) )
      cleanup.insert(kv.first);
  }

  std::set<std::string> emitted;
  auto emit = [&](size_t idx, const StlIdCandidate &c) {
    std::string key = std::to_string(idx) + "|" + c.name + "|";
    for ( const std::string &s : c.containers )
      key += s + ",";
    key += "|";
    for ( const std::string &s : c.members )
      key += s + ",";
    if ( emitted.insert(key).second )
      out.emplace_back(idx, c);
  };

  // Immutable behaviour signatures, computed at most once per reference / feature (facts are
  // not mutated during this method). Allocated lazily so callgraphs without an elimination
  // comparison pay nothing.
  std::vector<StlBehaviourSignature> ref_behaviours;
  std::vector<char> ref_behaviour_ready;
  auto get_ref_behaviour = [&](size_t ri) -> const StlBehaviourSignature & {
    if ( ref_behaviours.empty() )
    {
      ref_behaviours.resize(ctx.refs.size());
      ref_behaviour_ready.assign(ctx.refs.size(), 0);
    }
    if ( !ref_behaviour_ready[ri] )
    {
      ref_behaviours[ri] = ref_behaviour(ctx.refs[ri], ctx.names);
      ref_behaviour_ready[ri] = 1;
    }
    return ref_behaviours[ri];
  };
  std::vector<StlBehaviourSignature> feature_behaviours;
  std::vector<char> feature_behaviour_ready;
  auto get_feature_behaviour = [&](size_t i) -> const StlBehaviourSignature & {
    if ( feature_behaviours.empty() )
    {
      feature_behaviours.resize(ctx.features.size());
      feature_behaviour_ready.assign(ctx.features.size(), 0);
    }
    if ( !feature_behaviour_ready[i] )
    {
      feature_behaviours[i] = feature_behaviour(ctx, ctx.features[i]);
      feature_behaviour_ready[i] = 1;
    }
    return feature_behaviours[i];
  };
  auto same_offset_set = [](const std::vector<int64_t> &a, const std::vector<int64_t> &b) {
    auto contains = [](const std::vector<int64_t> &v, int64_t x) {
      return std::find(v.begin(), v.end(), x) != v.end();
    };
    for ( int64_t x : a )
    {
      if ( !contains(b, x) )
        return false;
    }
    for ( int64_t x : b )
    {
      if ( !contains(a, x) )
        return false;
    }
    return true;
  };

  int iter = 0;
  const int max_iter = (int)ctx.features.size() + 8;
  bool changed = true;
  while ( changed && iter++ < max_iter )
  {
    changed = false;

    // Rule 1: thunk inheritance.
    for ( size_t i = 0; i < ctx.features.size(); ++i )
    {
      const StlFuncFeatures &f = ctx.features[i];
      if ( !f.thunk_like || f.callees.empty() )
        continue;
      std::vector<uint64_t> callee_eas;
      for ( const StlCallee &c : f.callees )
      {
        if ( c.ea != 0 && std::find(callee_eas.begin(), callee_eas.end(), c.ea) == callee_eas.end() )
          callee_eas.push_back(c.ea);
      }
      if ( callee_eas.size() != 1 )
        continue;
      const StlCallee &callee = f.callees[0];
      const KnState target = lookup_state(callee.ea);
      if ( target.name.empty() )
        continue;
      // A string/similarity hit on the target may be an ICF-aliased helper; several distinct
      // thunks can jump to the same helper while being different public wrappers.
      if ( target.evidence.rfind("string anchor", 0) == 0
        || target.evidence.rfind("similarity", 0) == 0 )
        continue;
      const StlNameInfo ti = ctx.names.parse(target.name);
      if ( !ti.is_stl )
        continue;
      KnState &ks = known[f.ea];
      if ( !ks.name.empty() )
        continue;
      ks.name = target.name;
      ks.element = ti.element;
      if ( !ti.container.empty() )
        ks.add_container(ti.container);
      else
      {
        for ( const std::string &s : target.containers )
          ks.add_container(s);
      }
      if ( !ti.member.empty() )
        ks.add_member(ti.member);
      else
      {
        for ( const std::string &s : target.members )
          ks.add_member(s);
      }
      ks.confidence = 0.9;
      ks.evidence = "thunk inheritance";
      StlIdCandidate c = state_to_candidate(ks, "thunk inherits " + target.name, 0.9);
      emit(i, c);
      changed = true;
    }

    // Rule 2: container propagation through arg0.
    for ( size_t i = 0; i < ctx.features.size(); ++i )
    {
      const StlFuncFeatures &f = ctx.features[i];
      std::set<std::string> callee_containers;
      for ( uint64_t ea : f.arg0_forward )
      {
        const auto it = known.find(ea);
        if ( it != known.end() && it->second.containers.size() == 1 && !it->second.members.empty() )
          callee_containers.insert(it->second.containers[0]);
      }
      for ( const auto &p : f.typed_arg0_callees )
      {
        const auto it = known.find(p.first);
        if ( it != known.end() && it->second.containers.size() == 1
          && it->second.containers[0] == p.second && !it->second.members.empty() )
          callee_containers.insert(p.second);
      }
      for ( const std::string &C : callee_containers )
      {
        const StlLayout *layout = stl_layout(C);
        if ( layout == nullptr )
          continue;
        bool touches = false;
        for ( int64_t off : f.arg0_offsets )
        {
          for ( const StlField &field : layout->fields )
          {
            if ( (int64_t)field.offset == off )
            {
              touches = true;
              break;
            }
          }
          if ( touches )
            break;
        }
        if ( !touches )
          continue;
        KnState &ks = known[f.ea];
        if ( std::find(ks.containers.begin(), ks.containers.end(), C) != ks.containers.end() )
          continue;
        ks.add_container(C);
        ks.confidence = 0.7;
        ks.evidence = "arg0 propagation";
        StlIdCandidate c;
        c.containers.push_back(C);
        c.confidence = 0.7;
        c.evidence = "arg0 propagation";
        emit(i, c);
        changed = true;
      }
    }

    // Rule 3: cleanup closure.
    bool cleanup_changed = true;
    while ( cleanup_changed )
    {
      cleanup_changed = false;
      for ( size_t i = 0; i < ctx.features.size(); ++i )
      {
        const StlFuncFeatures &f = ctx.features[i];
        if ( cleanup.count(f.ea) != 0 || f.callees.empty() )
          continue;
        bool any = false;
        bool all = true;
        for ( const StlCallee &c : f.callees )
        {
          if ( c.ea == 0 )
            continue;
          any = true;
          if ( cleanup.count(c.ea) != 0 )
            continue;
          bool by_name = is_cleanup_name(c.name, ctx.names);
          if ( !by_name )
          {
            if ( const StlFuncFeatures *cf = feature_by_ea(ctx, c.ea) )
              by_name = is_cleanup_name(cf->name, ctx.names);
          }
          if ( !by_name )
          {
            const auto it = known.find(c.ea);
            if ( it != known.end() && is_cleanup_name(it->second.name, ctx.names) )
              by_name = true;
          }
          if ( !by_name )
          {
            all = false;
            break;
          }
        }
        if ( any && all )
        {
          cleanup.insert(f.ea);
          cleanup_changed = true;
          changed = true;
        }
      }
    }
    for ( size_t i = 0; i < ctx.features.size(); ++i )
    {
      const StlFuncFeatures &f = ctx.features[i];
      if ( cleanup.count(f.ea) == 0 )
        continue;
      std::string C;
      const auto it = known.find(f.ea);
      if ( it != known.end() && it->second.containers.size() == 1 )
        C = it->second.containers[0];
      else if ( !f.is_libfunc )
      {
        const StlNameInfo info = ctx.names.parse(f.name);
        if ( info.is_stl && !info.container.empty() )
          C = info.container;
      }
      if ( C.empty() )
        continue;
      KnState &ks = known[f.ea];
      if ( std::find(ks.containers.begin(), ks.containers.end(), C) != ks.containers.end() )
        continue;
      ks.add_container(C);
      ks.confidence = 0.65;
      ks.evidence = "cleanup closure";
      StlIdCandidate c;
      c.containers.push_back(C);
      c.confidence = 0.65;
      c.evidence = "cleanup closure";
      emit(i, c);
      changed = true;
    }

    // Rule 4: elimination against reference rows.
    if ( ctx.refs_loaded )
    {
      for ( size_t i = 0; i < ctx.features.size(); ++i )
      {
        const StlFuncFeatures &f = ctx.features[i];
        const auto kit = known.find(f.ea);
        if ( kit == known.end() )
          continue;
        KnState &ks = kit->second;
        if ( ks.containers.size() != 1 || !ks.members.empty() || !ks.name.empty() )
          continue;
        if ( destructor_like(ctx, f) )
          continue;
        const std::string C = ks.containers[0];
        std::vector<const StlRefRow *> survivors;
        const bool vtable_writer = !f.vtable_writes.empty();
        const auto bucket = ctx.indexes.refs_by_container.find(C);
        if ( bucket != ctx.indexes.refs_by_container.end() )
        {
          std::vector<const StlRefEntry *> cheap;
          for ( const StlRefEntry &entry : bucket->second )
          {
            const StlRefRow &r = *entry.row;
            if ( r.gt_member.empty() || r.gt_container != C || r.name.empty() )
              continue;
            // Destructors also reset the vptr, but destroyer-like functions are filtered above;
            // for the remaining vtable writers a destructor reference row is the wrong kind.
            if ( vtable_writer && r.gt_member == "dtor" )
              continue;
            // Cheap equivalence checks matching the head of behaviour_match before building
            // the cached string/class sets.
            if ( r.arg_count != f.arg_count || r.ret_width != f.ret_width )
              continue;
            if ( !same_offset_set(f.arg0_offsets, r.arg0_offsets) )
              continue;
            bool strings_ok = true;
            for ( const std::string &s : f.strings )
            {
              if ( std::find(r.strings.begin(), r.strings.end(), s) == r.strings.end() )
              {
                strings_ok = false;
                break;
              }
            }
            if ( strings_ok )
              cheap.push_back(&entry);
          }
          if ( !cheap.empty() )
          {
            const StlBehaviourSignature &feature_sig_i = get_feature_behaviour(i);
            for ( const StlRefEntry *entry : cheap )
            {
              if ( !feature_sig_i.callee_classes.empty()
                && !behaviour_match(feature_sig_i, get_ref_behaviour(entry->index)) )
                continue;
              survivors.push_back(entry->row);
            }
          }
        }
        if ( survivors.empty() )
          continue;
        std::set<std::string> members;
        for ( const StlRefRow *r : survivors )
          members.insert(r->gt_member);
        if ( members.size() != 1 )
          continue;
        bool added = false;
        std::set<std::string> seen_names;
        for ( const StlRefRow *r : survivors )
        {
          if ( !seen_names.insert(r->name).second )
            continue;
          StlIdCandidate c;
          c.containers.push_back(C);
          c.members.push_back(r->gt_member);
          c.element = r->gt_element;
          c.name = r->name;
          c.confidence = 0.8;
          c.evidence = "elimination";
          emit(i, c);
          if ( ks.name.empty() )
          {
            ks.name = r->name;
            ks.element = r->gt_element;
            ks.add_member(r->gt_member);
            ks.confidence = 0.8;
            ks.evidence = "elimination";
            added = true;
          }
        }
        if ( added )
          changed = true;
      }
    }
  }
  return out;
}

} // namespace trex::interproc::detail
