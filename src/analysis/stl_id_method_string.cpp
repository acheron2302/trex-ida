#include "stl_id_detail.hpp"
#include "stl_prior.hpp"

#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace trex::interproc::detail {

// ------------------------------------------------------------------ method 3: string anchor
namespace {

struct AnchorInfo
{
  std::set<std::string> table_containers;
  std::map<std::pair<std::string, std::string>, std::set<std::string>> names_by_cm;
};

/// A string literal alone can appear in a user function that inlined an STL member (/O2).
/// Require independent structural evidence that this function is a member of `container`
/// before attaching a member name; otherwise only the container is reported.
bool string_anchor_strong_for_container(const StlFuncFeatures &f, const std::string &container)
{
  if ( container.empty() )
    return true;
  if ( !f.arg_types.empty() && stl_container_from_type(f.arg_types[0]) == container )
    return true;
  if ( const StlLayout *layout = stl_layout(container) )
  {
    for ( int64_t off : f.arg0_offsets )
    {
      for ( const StlField &field : layout->fields )
      {
        if ( (int64_t)field.offset == off )
          return true;
      }
    }
  }
  // Static throw helpers (`_Xlength`, `_Xrange`, `_Throw_tree_length_error`, ...) take no
  // arguments and hold no container-typed locals.
  if ( f.arg_count == 0 && f.arg_types.empty() && f.local_types.empty() )
    return true;
  return false;
}

} // namespace

StlCandidateRows method_string(StlMethodContext &ctx)
{
  StlCandidateRows out;
  std::map<std::string, AnchorInfo> anchors;
  for ( const StlStringAnchor &a : stl_string_anchors() )
  {
    AnchorInfo &info = anchors[a.literal];
    for ( const std::string &c : a.containers )
      info.table_containers.insert(c);
  }
  if ( ctx.refs_loaded )
  {
    for ( const StlRefRow &r : ctx.refs )
    {
      if ( !r.gt_stl || r.gt_member.empty() || r.name.empty() )
        continue;
      for ( const std::string &lit : r.strings )
      {
        AnchorInfo &info = anchors[lit];
        info.names_by_cm[{ r.gt_container, r.gt_member }].insert(r.name);
      }
    }
  }

  for ( size_t i = 0; i < ctx.features.size(); ++i )
  {
    const StlFuncFeatures &f = ctx.features[i];
    std::set<std::string> matched;
    std::set<std::string> table_containers;
    std::map<std::pair<std::string, std::string>, std::set<std::string>> cm_names;
    for ( const std::string &s : f.strings )
    {
      const auto it = anchors.find(s);
      if ( it == anchors.end() )
        continue;
      if ( it->second.table_containers.empty() && it->second.names_by_cm.empty() )
        continue; // evidence-only anchor
      matched.insert(s);
      for ( const std::string &c : it->second.table_containers )
        table_containers.insert(c);
      for ( const auto &kv : it->second.names_by_cm )
      {
        std::set<std::string> &dst = cm_names[kv.first];
        dst.insert(kv.second.begin(), kv.second.end());
      }
    }
    if ( matched.empty() )
      continue;

    std::string lit_list;
    for ( const std::string &s : matched )
    {
      if ( !lit_list.empty() )
        lit_list += ",";
      lit_list += s;
    }

    if ( !cm_names.empty() )
    {
      std::set<std::string> containers;
      std::set<std::string> members;
      for ( const auto &kv : cm_names )
      {
        containers.insert(kv.first.first);
        members.insert(kv.first.second);
      }
      if ( containers.size() == 1 )
      {
        const std::string C = *containers.begin();
        if ( members.size() == 1 && string_anchor_strong_for_container(f, C) )
        {
          const std::string M = *members.begin();
          for ( const std::string &name : cm_names.begin()->second )
          {
            StlIdCandidate c;
            if ( !C.empty() )
              c.containers.push_back(C);
            c.members.push_back(M);
            c.element = ctx.names.parse(name).element;
            c.name = name;
            c.confidence = 0.95;
            c.evidence = "string anchor: " + lit_list;
            out.emplace_back(i, std::move(c));
          }
        }
        else if ( members.size() == 1 )
        {
          StlIdCandidate c;
          if ( !C.empty() )
            c.containers.push_back(C);
          c.confidence = 0.6;
          c.evidence = "string anchor container-level (weak structure): " + lit_list;
          out.emplace_back(i, std::move(c));
        }
        else
        {
          StlIdCandidate c;
          if ( !C.empty() )
            c.containers.push_back(C);
          c.members.assign(members.begin(), members.end());
          c.confidence = 0.9;
          c.evidence = "string anchor container-level (" + std::to_string(members.size())
                       + " member(s)): " + lit_list;
          out.emplace_back(i, std::move(c));
        }
      }
      else
      {
        StlIdCandidate c;
        c.containers.assign(containers.begin(), containers.end());
        c.members.assign(members.begin(), members.end());
        c.confidence = 0.5;
        c.evidence = "string anchor ambiguous: " + lit_list;
        out.emplace_back(i, std::move(c));
      }
      continue;
    }

    // No reference rows carry this literal: fall back to the anchor table's containers.
    if ( table_containers.size() > 1 )
    {
      StlIdCandidate c;
      c.containers.assign(table_containers.begin(), table_containers.end());
      c.confidence = 0.5;
      c.evidence = "string anchor ambiguous: " + lit_list;
      out.emplace_back(i, std::move(c));
    }
    else if ( table_containers.size() == 1 )
    {
      StlIdCandidate c;
      c.containers.push_back(*table_containers.begin());
      c.confidence = 0.6;
      c.evidence = "string anchor container-level (0 member(s)): " + lit_list;
      out.emplace_back(i, std::move(c));
    }
  }
  return out;
}

} // namespace trex::interproc::detail
