#include "stl_id_detail.hpp"
#include "stl_id_util.hpp"
#include "stl_prior.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace trex::interproc::detail {

namespace {

bool stl_name_candidate(const std::string &name)
{
  size_t i = 0;
  const size_t n = name.size();
  bool changed = true;
  while ( changed )
  {
    changed = false;
    if ( n - i >= 2 && name.compare(i, 2, "j_") == 0 )
    {
      i += 2;
      changed = true;
    }
    if ( n - i >= 6 && name.compare(i, 6, "__imp_") == 0 )
    {
      i += 6;
      changed = true;
    }
  }
  if ( i >= n )
    return false;
  if ( name[i] == '?' )
    return true;
  return name.find("std::", i) != std::string::npos;
}

std::string_view known_token_view(const std::string &raw_name)
{
  size_t pos = 0;
  const size_t size = raw_name.size();
  bool changed = true;
  while ( changed )
  {
    changed = false;
    if ( size - pos >= 2 && raw_name.compare(pos, 2, "j_") == 0 )
    {
      pos += 2;
      changed = true;
    }
    if ( size - pos >= 6 && raw_name.compare(pos, 6, "__imp_") == 0 )
    {
      pos += 6;
      changed = true;
    }
  }
  auto is = [&](const char *literal) {
    const size_t len = std::strlen(literal);
    return size - pos == len && raw_name.compare(pos, len, literal) == 0;
  };
  if ( is("malloc") || is("calloc") || is("free") || is("memcpy") || is("memmove")
    || is("memset") || is("_Xlength_error") || is("_Xout_of_range") || is("_Xbad_alloc")
    || is("_CxxThrowException") || is("__security_check_cookie")
    || is("_malloc_base") || is("_calloc_base") || is("_free_base") || is("__free_base") )
    return std::string_view(raw_name).substr(pos);
  if ( size - pos >= 4 && raw_name.compare(pos, 4, "??2@") == 0 )
    return "operator new";
  if ( size - pos >= 4 && raw_name.compare(pos, 4, "??3@") == 0 )
    return "operator delete";
  return {};
}

bool vec_has(const std::vector<std::string> &v, const std::string &s)
{
  return std::find(v.begin(), v.end(), s) != v.end();
}

std::set<std::string> to_string_set(const std::vector<std::string> &v)
{
  return std::set<std::string>(v.begin(), v.end());
}

template <typename T>
void sort_unique(std::vector<T> &v)
{
  std::sort(v.begin(), v.end());
  v.erase(std::unique(v.begin(), v.end()), v.end());
}

std::set<int64_t> offset_set(const std::vector<int64_t> &v)
{
  return std::set<int64_t>(v.begin(), v.end());
}

std::string callee_class_of_feature_callee(const StlMethodContext &ctx, const StlCallee &c)
{
  const auto it = ctx.facts.known_class.find(c.ea);
  if ( it != ctx.facts.known_class.end() && !it->second.empty() )
    return it->second;
  return ctx.names.class_of(c.name);
}

} // namespace

StlNameInfo StlNameCache::parse(const std::string &name) const
{
  if ( !stl_name_candidate(name) )
    return StlNameInfo();
  const auto it = parsed_.find(name);
  if ( it != parsed_.end() )
    return it->second;
  StlNameInfo info = parse_stl_name(name);
  if ( info.is_stl )
    parsed_[name] = info;
  return info;
}

std::string_view StlNameCache::class_of_view(const std::string &name) const
{
  const std::string_view tok = known_token_view(name);
  if ( !tok.empty() )
    return tok;
  const auto it = classes_.find(name);
  if ( it != classes_.end() )
    return it->second;
  const StlNameInfo info = parse(name);
  if ( !info.is_stl )
    return {};
  std::string value;
  if ( !info.container.empty() )
    value = info.container + "::" + info.member;
  else
    value = info.member;
  if ( value.empty() )
    return {};
  return classes_.emplace(name, std::move(value)).first->second;
}

std::string StlNameCache::class_of(const std::string &name) const
{
  return std::string(class_of_view(name));
}

void KnState::add_container(const std::string &c)
{
  if ( !c.empty() && !vec_has(containers, c) )
    containers.push_back(c);
}

void KnState::add_member(const std::string &m)
{
  if ( !m.empty() && !vec_has(members, m) )
    members.push_back(m);
}

std::string known_token_for_name(const std::string &raw_name)
{
  return std::string(known_token_view(raw_name));
}

std::string class_of_name(const std::string &name, StlNameCache &cache)
{
  return cache.class_of(name);
}

void remember_known_class(StlMethodContext &ctx, uint64_t ea, const std::string &token)
{
  ctx.facts.known_class[ea] = token;
}

const StlFuncFeatures *feature_by_ea(const StlMethodContext &ctx, uint64_t ea)
{
  const auto it = ctx.indexes.feature_index.find(ea);
  if ( it == ctx.indexes.feature_index.end() )
    return nullptr;
  return &ctx.features[it->second];
}

bool destructor_like(const StlMethodContext &ctx, const StlFuncFeatures &f)
{
  auto is_dtor_ea = [&](uint64_t ea) -> bool {
    if ( ea == 0 )
      return false;
    const auto kc = ctx.facts.known_class.find(ea);
    if ( kc != ctx.facts.known_class.end()
      && (kc->second == "operator delete" || kc->second == "dtor") )
      return true;
    if ( const StlFuncFeatures *cf = feature_by_ea(ctx, ea) )
    {
      if ( cf->name.find("_Tidy") != std::string::npos )
        return true;
      const StlNameInfo info = ctx.names.parse(cf->name);
      if ( info.is_stl && (info.member == "dtor" || info.member == "operator delete") )
        return true;
    }
    return false;
  };
  const StlNameInfo self = ctx.names.parse(f.name);
  if ( self.is_stl && (self.member == "dtor" || self.member == "operator delete") )
    return true;
  if ( f.name.find("_Tidy") != std::string::npos )
    return true;
  for ( const StlCallee &c : f.callees )
  {
    const std::string cl = ctx.names.class_of(c.name);
    if ( cl == "operator delete" || cl.find("::dtor") != std::string::npos
      || cl == "dtor" )
      return true;
    const std::string stripped = stl_strip_import_prefix(c.name);
    if ( stripped == "free" || stripped == "_free_base" || stripped == "__free_base" )
      return true;
    if ( stripped.find("exception_destroy") != std::string::npos
      || stripped.find("_Tidy") != std::string::npos )
      return true;
    if ( is_dtor_ea(c.ea) )
      return true;
  }
  for ( uint64_t ea : f.arg0_forward )
  {
    if ( is_dtor_ea(ea) )
      return true;
  }
  return false;
}

void seed_state(KnState &ks, const StlIdCandidate &c)
{
  for ( const std::string &s : c.containers )
    ks.add_container(s);
  for ( const std::string &s : c.members )
    ks.add_member(s);
  if ( !c.name.empty() && ks.name.empty() )
  {
    ks.name = c.name;
    ks.element = c.element;
    ks.evidence = c.evidence;
    ks.confidence = c.confidence;
  }
}

StlIdCandidate state_to_candidate(const KnState &ks, const std::string &evidence, double confidence)
{
  StlIdCandidate c;
  c.containers = ks.containers;
  c.members = ks.members;
  c.element = ks.element;
  c.name = ks.name;
  c.confidence = confidence;
  c.evidence = evidence;
  return c;
}

bool bytes_match(const StlFuncFeatures &f, const StlRefRow &r, uint32_t max_mismatch,
                 uint32_t &mismatches)
{
  mismatches = 0;
  if ( f.size != r.size || f.bytes.empty() || r.bytes.empty() )
    return false;
  if ( f.bytes.size() != r.bytes.size() )
    return false;
  if ( f.mask.size() < f.bytes.size() )
    return false;
  for ( size_t i = 0; i < r.bytes.size(); ++i )
  {
    if ( i >= r.mask.size() || r.mask[i] == 0 )
      continue;
    const bool ok = f.mask[i] != 0 && f.bytes[i] == r.bytes[i];
    if ( !ok )
    {
      ++mismatches;
      if ( mismatches > max_mismatch )
        return false;
    }
  }
  return true;
}

bool callee_check(const std::set<std::string> &target_names,
                  const std::set<std::string> &ref_names)
{
  for ( const std::string &name : ref_names )
  {
    if ( target_names.count(name) == 0 )
      return false;
  }
  return true;
}

StlBehaviourSignature feature_behaviour(const StlMethodContext &ctx, const StlFuncFeatures &f)
{
  StlBehaviourSignature s;
  s.arg_count = f.arg_count;
  s.ret_width = f.ret_width;
  s.offsets = offset_set(f.arg0_offsets);
  s.strings = to_string_set(f.strings);
  for ( const StlCallee &c : f.callees )
  {
    const std::string cl = callee_class_of_feature_callee(ctx, c);
    if ( !cl.empty() )
      s.callee_classes.insert(cl);
  }
  return s;
}

StlBehaviourSignature ref_behaviour(const StlRefRow &r, StlNameCache &cache)
{
  StlBehaviourSignature s;
  s.arg_count = r.arg_count;
  s.ret_width = r.ret_width;
  s.offsets = offset_set(r.arg0_offsets);
  s.strings = to_string_set(r.strings);
  for ( const StlCallee &c : r.callees )
  {
    const std::string cl = class_of_name(c.name, cache);
    if ( !cl.empty() )
      s.callee_classes.insert(cl);
  }
  return s;
}

bool behaviour_match(const StlBehaviourSignature &target, const StlBehaviourSignature &ref)
{
  if ( target.arg_count != ref.arg_count || target.ret_width != ref.ret_width )
    return false;
  if ( target.offsets != ref.offsets )
    return false;
  for ( const std::string &s : target.strings )
  {
    if ( ref.strings.count(s) == 0 )
      return false;
  }
  for ( const std::string &cl : target.callee_classes )
  {
    if ( ref.callee_classes.count(cl) == 0 )
      return false;
  }
  return true;
}

SimSig feature_sig(const StlMethodContext &ctx, const StlFuncFeatures &f)
{
  SimSig s;
  s.offsets = f.arg0_offsets;
  sort_unique(s.offsets);
  s.strings = f.strings;
  sort_unique(s.strings);
  s.arg_count = f.arg_count;
  s.ret_width = f.ret_width;
  s.callee_classes.reserve(f.callees.size());
  for ( const StlCallee &c : f.callees )
  {
    const auto kit = ctx.facts.known_class.find(c.ea);
    const std::string_view cl =
        kit != ctx.facts.known_class.end() && !kit->second.empty()
            ? std::string_view(kit->second)
            : ctx.names.class_of_view(c.name);
    if ( !cl.empty() )
      s.callee_classes.push_back(cl);
  }
  sort_unique(s.callee_classes);
  const auto it = ctx.indexes.feature_callers.find(f.ea);
  if ( it != ctx.indexes.feature_callers.end() )
  {
    for ( uint64_t caller_ea : it->second )
    {
      const auto cit = ctx.facts.known_class.find(caller_ea);
      if ( cit != ctx.facts.known_class.end() && !cit->second.empty() )
      {
        s.caller_classes.push_back(cit->second);
        continue;
      }
      if ( const StlFuncFeatures *cf = feature_by_ea(ctx, caller_ea) )
      {
        const std::string_view cl = ctx.names.class_of_view(cf->name);
        if ( !cl.empty() )
          s.caller_classes.push_back(cl);
      }
    }
  }
  sort_unique(s.caller_classes);
  return s;
}

SimSig ref_sig(const StlMethodContext &ctx, const StlRefRow &r)
{
  SimSig s;
  s.offsets = r.arg0_offsets;
  sort_unique(s.offsets);
  s.strings = r.strings;
  sort_unique(s.strings);
  s.arg_count = r.arg_count;
  s.ret_width = r.ret_width;
  s.callee_classes.reserve(r.callees.size());
  for ( const StlCallee &c : r.callees )
  {
    const std::string_view cl = ctx.names.class_of_view(c.name);
    if ( !cl.empty() )
      s.callee_classes.push_back(cl);
  }
  sort_unique(s.callee_classes);
  const auto it = ctx.indexes.ref_callers.find(r.ea);
  if ( it != ctx.indexes.ref_callers.end() )
  {
    s.caller_classes.reserve(it->second.size());
    for ( uint64_t caller_ea : it->second )
    {
      const auto cit = ctx.indexes.refs_by_ea.find(caller_ea);
      if ( cit == ctx.indexes.refs_by_ea.end() )
        continue;
      const std::string_view cl = ctx.names.class_of_view(cit->second.row->name);
      if ( !cl.empty() )
        s.caller_classes.push_back(cl);
    }
  }
  sort_unique(s.caller_classes);
  return s;
}

} // namespace trex::interproc::detail
