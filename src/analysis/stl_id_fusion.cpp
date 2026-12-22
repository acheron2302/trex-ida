#include "stl_id_detail.hpp"

#include <algorithm>
#include <array>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace trex::interproc::detail {

namespace {

std::string join(const std::vector<std::string> &items, const char *sep)
{
  std::string out;
  for ( size_t i = 0; i < items.size(); ++i )
  {
    if ( i != 0 )
      out += sep;
    out += items[i];
  }
  return out;
}

} // namespace

StlCollapsedByMethod collapse_stl_candidates(
    const std::vector<StlFuncFeatures> &features, const std::vector<StlIdMethod> &enabled,
    const std::array<StlCandidateRows, kStlMethodCount> &candidates, StlNameCache &names)
{
  StlCollapsedByMethod collapsed;
  for ( StlIdMethod m : enabled )
  {
    const size_t mi = static_cast<size_t>(m);
    if ( mi < kStlMethodCount )
      collapsed[mi].resize(features.size());
  }

  // Predict other methods' elements per function for the element-ambiguity preference.
  std::map<size_t, std::map<StlIdMethod, std::set<std::string>>> predicted_elements;
  for ( StlIdMethod m : enabled )
  {
    const size_t mi = static_cast<size_t>(m);
    if ( mi >= kStlMethodCount )
      continue;
    for ( const auto &entry : candidates[mi] )
    {
      std::set<std::string> &dst = predicted_elements[entry.first][m];
      if ( !entry.second.element.empty() )
        dst.insert(entry.second.element);
      const StlNameInfo info = names.parse(entry.second.name);
      if ( !info.element.empty() )
        dst.insert(info.element);
    }
  }

  for ( StlIdMethod m : enabled )
  {
    const size_t mi = static_cast<size_t>(m);
    if ( mi >= kStlMethodCount )
      continue;
    std::map<size_t, std::vector<const StlIdCandidate *>> by_func;
    for ( const auto &entry : candidates[mi] )
    {
      if ( entry.first < features.size() )
        by_func[entry.first].push_back(&entry.second);
    }
    for ( const auto &kv : by_func )
    {
      const size_t idx = kv.first;
      const std::vector<const StlIdCandidate *> &group = kv.second;
      bool same_container_list = true;
      bool same_member_list = true;
      for ( size_t k = 1; k < group.size(); ++k )
      {
        if ( group[k]->containers != group[0]->containers )
          same_container_list = false;
        if ( group[k]->members != group[0]->members )
          same_member_list = false;
      }
      if ( same_container_list && same_member_list )
      {
        const StlIdCandidate *chosen = group[0];
        bool unverified = false;
        std::set<std::string> elements;
        for ( const StlIdCandidate *c : group )
        {
          const std::string e =
              !c->element.empty() ? c->element : names.parse(c->name).element;
          if ( !e.empty() )
            elements.insert(e);
        }
        if ( elements.size() > 1 )
        {
          // Prefer a candidate whose element another method predicted.
          const auto pred = predicted_elements.find(idx);
          if ( pred != predicted_elements.end() )
          {
            std::set<std::string> others;
            for ( const auto &pm : pred->second )
            {
              if ( pm.first == m )
                continue;
              others.insert(pm.second.begin(), pm.second.end());
            }
            bool matched = false;
            for ( const StlIdCandidate *c : group )
            {
              const std::string e =
                  !c->element.empty() ? c->element : names.parse(c->name).element;
              if ( !e.empty() && others.count(e) != 0 )
              {
                chosen = c;
                matched = true;
                break;
              }
            }
            if ( !matched )
              unverified = true;
          }
          else
          {
            unverified = true;
          }
        }
        StlCollapsed col;
        col.candidate = *chosen;
        col.element_unverified = unverified;
        collapsed[mi][idx] = col;
      }
      else
      {
        StlIdCandidate c;
        std::set<std::string> containers;
        std::set<std::string> members;
        double conf = 0.0;
        for ( const StlIdCandidate *x : group )
        {
          for ( const std::string &s : x->containers )
            containers.insert(s);
          for ( const std::string &s : x->members )
            members.insert(s);
          conf = std::max(conf, x->confidence);
        }
        c.containers.assign(containers.begin(), containers.end());
        c.members.assign(members.begin(), members.end());
        c.name.clear();
        c.confidence = conf * 0.5;
        c.evidence = "ambiguous candidates within method";
        StlCollapsed col;
        col.candidate = c;
        collapsed[mi][idx] = col;
      }
    }
  }
  return collapsed;
}

void append_stl_method_rows(const std::vector<StlFuncFeatures> &features,
                            const std::vector<StlIdMethod> &enabled,
                            const StlCollapsedByMethod &collapsed, StlIdStats &stats,
                            std::vector<StlIdRow> &report)
{
  for ( StlIdMethod m : enabled )
  {
    const size_t mi = static_cast<size_t>(m);
    if ( mi >= kStlMethodCount )
      continue;
    const std::vector<std::optional<StlCollapsed>> &rows = collapsed[mi];
    for ( size_t i = 0; i < rows.size() && i < features.size(); ++i )
    {
      if ( !rows[i].has_value() )
        continue;
      const StlCollapsed &col = *rows[i];
      const StlIdCandidate &c = col.candidate;
      const StlFuncFeatures &f = features[i];
      StlIdRow row;
      row.ea = f.ea;
      row.func = f.name;
      row.method = stl_id_method_name(m);
      row.confidence = c.confidence;
      row.container = join(c.containers, "|");
      row.member = join(c.members, "|");
      row.element = c.element;
      row.name = c.name;
      row.evidence = c.evidence;
      if ( col.element_unverified && !row.evidence.empty() )
        row.evidence += " element-unverified";
      else if ( col.element_unverified )
        row.evidence = "element-unverified";
      row.applied = false;
      report.push_back(row);
      if ( !c.name.empty() )
        stats.named[m]++;
      else
        stats.container_level[m]++;
    }
  }
}

void append_stl_fused_rows(const std::vector<StlFuncFeatures> &features,
                           const std::vector<StlIdMethod> &enabled,
                           const StlCollapsedByMethod &collapsed, StlIdStats &stats,
                           std::vector<StlIdRow> &report)
{
  std::array<bool, kStlMethodCount> enabled_flags{};
  for ( StlIdMethod m : enabled )
  {
    const size_t mi = static_cast<size_t>(m);
    if ( mi < kStlMethodCount )
      enabled_flags[mi] = true;
  }

  for ( size_t i = 0; i < features.size(); ++i )
  {
    const StlFuncFeatures &f = features[i];
    std::vector<std::string> containers;
    std::vector<std::string> members;
    std::string fixed_name;
    std::string fixed_element;
    std::string fixed_evidence;
    double fixed_conf = 0.0;
    bool any_candidate = false;
    double best_conf = 0.0;
    bool element_unverified = false;

    for ( StlIdMethod m : fusion_method_order() )
    {
      const size_t mi = static_cast<size_t>(m);
      if ( mi >= kStlMethodCount || !enabled_flags[mi] )
        continue;
      const std::vector<std::optional<StlCollapsed>> &mf = collapsed[mi];
      if ( i >= mf.size() || !mf[i].has_value() )
        continue;
      const StlCollapsed &col = *mf[i];
      const StlIdCandidate &c = col.candidate;
      any_candidate = true;
      best_conf = std::max(best_conf, c.confidence);

      const bool cand_fixes =
          !c.name.empty()
          && ((c.containers.size() == 1 && c.members.size() == 1)
              || (c.containers.empty() && c.members.size() == 1));
      if ( !fixed_name.empty() && cand_fixes && c.name != fixed_name )
      {
        stats.conflicts++;
        stats.log.push_back("stl_id: name conflict at "
                            + std::to_string((unsigned long long)f.ea) + ": kept "
                            + fixed_name + ", ignored " + c.name + " from "
                            + stl_id_method_name(m));
        continue;
      }

      bool compatible = true;
      if ( !c.containers.empty() )
      {
        if ( containers.empty() )
          containers = c.containers;
        else
        {
          std::vector<std::string> inter;
          for ( const std::string &s : containers )
          {
            if ( std::find(c.containers.begin(), c.containers.end(), s) != c.containers.end() )
              inter.push_back(s);
          }
          if ( !inter.empty() )
            containers = inter;
          else
          {
            compatible = false;
            stats.log.push_back("stl_id: container conflict at "
                                + std::to_string((unsigned long long)f.ea) + " ("
                                + stl_id_method_name(m) + ")");
          }
        }
      }
      if ( compatible )
      {
        for ( const std::string &mm : c.members )
        {
          if ( std::find(members.begin(), members.end(), mm) == members.end() )
            members.push_back(mm);
        }
      }

      if ( !c.name.empty() )
      {
        const bool cand_single = c.containers.size() == 1 && c.members.size() == 1;
        const bool cand_free = c.containers.empty() && c.members.size() == 1;
        if ( cand_single && containers.size() == 1 && members.size() == 1
          && containers[0] == c.containers[0] && members[0] == c.members[0] )
        {
          if ( fixed_name.empty() )
          {
            fixed_name = c.name;
            fixed_element = c.element;
            fixed_evidence = c.evidence;
            fixed_conf = c.confidence;
            element_unverified = col.element_unverified;
          }
          else if ( fixed_name != c.name )
          {
            stats.conflicts++;
            stats.log.push_back("stl_id: name conflict at "
                                + std::to_string((unsigned long long)f.ea) + ": kept "
                                + fixed_name + ", ignored " + c.name + " from "
                                + stl_id_method_name(m));
          }
        }
        else if ( cand_free && containers.empty() && members.size() == 1 )
        {
          if ( fixed_name.empty() )
          {
            fixed_name = c.name;
            fixed_element = c.element;
            fixed_evidence = c.evidence;
            fixed_conf = c.confidence;
            element_unverified = col.element_unverified;
          }
        }
      }
    }

    StlIdRow fused;
    fused.ea = f.ea;
    fused.func = f.name;
    fused.method = "fused";
    if ( !fixed_name.empty() )
    {
      fused.confidence = fixed_conf;
      fused.container = containers.empty() ? "" : containers[0];
      fused.member = members.empty() ? "" : members[0];
      fused.element = fixed_element;
      fused.name = fixed_name;
      fused.evidence = fixed_evidence;
      if ( element_unverified )
      {
        fused.evidence += " element-unverified";
        stats.element_unverified++;
      }
      fused.applied = f.auto_name;
    }
    else
    {
      fused.confidence = any_candidate ? best_conf : 0.0;
      fused.container = join(containers, "|");
      fused.member = join(members, "|");
      fused.element = "";
      fused.name = "";
      fused.evidence = any_candidate ? "container-level (unresolved)" : "no candidate";
      fused.applied = false;
    }
    report.push_back(fused);
  }
}

} // namespace trex::interproc::detail
