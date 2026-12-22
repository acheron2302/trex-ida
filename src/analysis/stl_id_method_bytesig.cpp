#include "stl_id_detail.hpp"
#include "stl_id_util.hpp"
#include "stl_prior.hpp"

#include <algorithm>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace trex::interproc::detail {

namespace {
constexpr uint32_t kMinBytesigSize = 16;

/// Confirms a unique byte-signature reference row when its callee names do not overlap the
/// target. Callee names come from different naming universes between a reference dump and a
/// stripped binary, so a matching argument type, a touched layout field, or a shared string
/// literal is used as the independent structural check instead.
bool structural_corroboration(const StlFuncFeatures &f, const StlRefRow &r,
                              const std::vector<const StlRefEntry *> &rows,
                              const char *&kind)
{
  if ( !r.gt_container.empty() && !f.arg_types.empty()
    && stl_container_from_type(f.arg_types[0]) == r.gt_container )
  {
    kind = "type";
    return true;
  }
  if ( const StlLayout *layout = stl_layout(r.gt_container) )
  {
    for ( int64_t off : f.arg0_offsets )
    {
      for ( const StlField &field : layout->fields )
      {
        if ( static_cast<int64_t>(field.offset) == off )
        {
          kind = "layout";
          return true;
        }
      }
    }
  }
  if ( !f.strings.empty() )
  {
    for ( const StlRefEntry *entry : rows )
    {
      const StlRefRow &row = *entry->row;
      if ( row.gt_container != r.gt_container || row.gt_member != r.gt_member )
        continue;
      for ( const std::string &literal : f.strings )
      {
        if ( std::find(row.strings.begin(), row.strings.end(), literal) != row.strings.end() )
        {
          kind = "strings";
          return true;
        }
      }
    }
  }
  kind = "";
  return false;
}
} // namespace

// ------------------------------------------------------------------ method 2: bytesig
StlCandidateRows method_bytesig(StlMethodContext &ctx)
{
  StlCandidateRows out;
  if ( !ctx.refs_loaded )
    return out;

  const uint32_t max_mismatch = ctx.options.max_mismatch;
  for ( size_t i = 0; i < ctx.features.size(); ++i )
  {
    const StlFuncFeatures &f = ctx.features[i];
    if ( f.bytes.empty() || f.size < kMinBytesigSize )
      continue;
    const auto bucket = ctx.indexes.refs_by_size.find(f.size);
    if ( bucket == ctx.indexes.refs_by_size.end() )
      continue;

    std::set<std::string> target_names;
    for ( const StlCallee &callee : f.callees )
    {
      if ( !callee.name.empty() )
        target_names.insert(stl_strip_import_prefix(callee.name));
    }

    std::vector<const StlRefEntry *> byte_matches;
    for ( const StlRefEntry &entry : bucket->second )
    {
      const StlRefRow &r = *entry.row;
      if ( !r.gt_stl || r.gt_member.empty() || r.bytes.empty() || r.thunk_like || r.name.empty() )
        continue;
      if ( r.size < kMinBytesigSize )
        continue;
      uint32_t mismatches = 0;
      if ( bytes_match(f, r, max_mismatch, mismatches) )
        byte_matches.push_back(&entry);
    }
    if ( byte_matches.empty() )
      continue;

    // The reference DB can label one byte signature with several (container, member) pairs
    // (ICF and shared trivial bodies). Callee filtering must not collapse that ambiguity into a
    // single name, because callee names differ between the reference dump and a stripped binary.
    std::set<std::pair<std::string, std::string>> signature_labels;
    for ( const StlRefEntry *entry : byte_matches )
      signature_labels.insert({ entry->row->gt_container, entry->row->gt_member });

    if ( signature_labels.size() > 1 )
    {
      std::set<std::string> containers;
      std::set<std::string> members;
      for ( const auto &label : signature_labels )
      {
        containers.insert(label.first);
        members.insert(label.second);
      }
      // Several containers: bytes cannot identify the container. One container with several
      // members stays a container-level clue.
      if ( containers.size() == 1 )
      {
        StlIdCandidate c;
        if ( !containers.begin()->empty() )
          c.containers.push_back(*containers.begin());
        c.members.assign(members.begin(), members.end());
        c.confidence = 0.5;
        c.evidence =
            "byte signature ambiguous (" + std::to_string(byte_matches.size()) + " rows)";
        out.emplace_back(i, std::move(c));
      }
      continue;
    }

    std::vector<const StlRefEntry *> survivors;
    for ( const StlRefEntry *entry : byte_matches )
    {
      if ( callee_check(target_names, ctx.indexes.ref_callee_names[entry->index]) )
        survivors.push_back(entry);
    }
    if ( survivors.empty() )
    {
      const StlRefRow &r = *byte_matches.front()->row;
      const char *kind = "";
      if ( structural_corroboration(f, r, byte_matches, kind) )
      {
        StlIdCandidate c;
        c.containers.push_back(r.gt_container);
        c.members.push_back(r.gt_member);
        c.element = r.gt_element;
        c.name = r.name;
        c.confidence = 0.85;
        c.evidence = std::string("byte signature match (corroborated: ") + kind + ")";
        out.emplace_back(i, std::move(c));
      }
      continue;
    }

    const double conf = (byte_matches.size() > 1 && survivors.size() == 1) ? 0.9 : 1.0;
    std::set<std::string> seen_names;
    for ( const StlRefEntry *entry : survivors )
    {
      const StlRefRow &r = *entry->row;
      if ( !seen_names.insert(r.name).second )
        continue;
      StlIdCandidate c;
      c.containers.push_back(r.gt_container);
      c.members.push_back(r.gt_member);
      c.element = r.gt_element;
      c.name = r.name;
      c.confidence = conf;
      c.evidence = "byte signature match";
      out.emplace_back(i, std::move(c));
    }
  }
  return out;
}

} // namespace trex::interproc::detail
