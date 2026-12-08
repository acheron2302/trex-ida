// Implementation of trexida::plan::build_plan — see type_plan.hpp.
//
// Reads the printer's structured `CType` graph (never its text) plus the structural types it was
// built from, and decides for every aggregate member: its byte offset, the byte extent it owns,
// and whether IDA can represent the type at all (otherwise it becomes a gap member).

#include "type_plan.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <trex/c_types.hpp>
#include <trex/containers.hpp>
#include <trex/joinable_container.hpp>
#include <trex/structural.hpp>

namespace trexida::plan
{

namespace
{

using trex::AggregateSize;
using trex::CType;
using trex::Index;
using trex::StructuralType;

/// Byte sizes of the scalar spellings the printer emits (`builtin_to_printable`, c_types.cpp:108).
/// `void` is absent: it carries no size, and a bare `void` member is always a gap.
const std::map<std::string, std::size_t> &scalar_sizes()
{
  static const std::map<std::string, std::size_t> sizes = {
    { "bool", 1 },            { "char", 1 },            { "unsigned char", 1 },
    { "wchar_t", 2 },         { "int8_t", 1 },          { "uint8_t", 1 },
    { "int16_t", 2 },         { "uint16_t", 2 },        { "int32_t", 4 },
    { "uint32_t", 4 },        { "int64_t", 8 },         { "uint64_t", 8 },
    { "int128_t", 16 },       { "uint128_t", 16 },      { "float", 4 },
    { "double", 8 },          { "long double", 8 },
    // TRex's "bytes but no type information" spellings. They are gaps, but they do have a width.
    { "undefined", 1 },       { "undefined1", 1 },      { "undefined2", 2 },
    { "undefined4", 4 },      { "undefined8", 8 },      { "padding", 1 },
    { "int256_t", 32 },       { "uint256_t", 32 },
  };
  return sizes;
}

/// `padding[N]` -> N, otherwise std::nullopt.
std::optional<std::size_t> padding_extent(const std::string &spelling)
{
  const std::string prefix = "padding[";
  if ( spelling.size() <= prefix.size() + 1 || spelling.rfind(prefix, 0) != 0
       || spelling.back() != ']' )
    return std::nullopt;
  const std::string digits =
    spelling.substr(prefix.size(), spelling.size() - prefix.size() - 1);
  if ( digits.empty()
       || digits.find_first_not_of("0123456789") != std::string::npos )
    return std::nullopt;
  return (std::size_t)strtoull(digits.c_str(), nullptr, 10);
}

/// Base name of `T[]` / `T[]*` (star-suffix forms included), or std::nullopt.
std::optional<std::string> unsized_array_base(const std::string &spelling)
{
  const size_t bracket = spelling.find("[]");
  if ( bracket == std::string::npos )
    return std::nullopt;
  for ( size_t k = bracket + 2; k < spelling.size(); ++k )
    if ( spelling[k] == '*' )
      return std::nullopt; // `T[]*` is a pointer, not an array by value
  return spelling.substr(0, bracket);
}

/// Strip a trailing run of `*` (and the whitespace before it). `pointer_depth` counts the stars.
std::pair<std::string, std::size_t> split_stars(const std::string &spelling)
{
  size_t end = spelling.size();
  while ( end > 0 && (spelling[end - 1] == '*' || spelling[end - 1] == ' ') )
    --end;
  size_t stars = 0;
  for ( size_t k = end; k < spelling.size(); ++k )
    if ( spelling[k] == '*' )
      ++stars;
  return { spelling.substr(0, end), stars };
}

/// `T[N]` -> (T, N), otherwise std::nullopt.
std::optional<std::pair<std::string, std::size_t>> fixed_array(const std::string &spelling)
{
  if ( spelling.empty() || spelling.back() != ']' )
    return std::nullopt;
  const size_t open = spelling.find('[');
  if ( open == std::string::npos )
    return std::nullopt;
  const std::string digits = spelling.substr(open + 1, spelling.size() - open - 2);
  if ( digits.empty() || digits.find_first_not_of("0123456789") != std::string::npos )
    return std::nullopt;
  return std::make_pair(spelling.substr(0, open),
                        (std::size_t)strtoull(digits.c_str(), nullptr, 10));
}

/// A structural index for a printer type name, or nullopt when no live type carries that name.
///
/// The mapping is built from the printer itself: it walks the indices the printer named and
/// inverts that map, so a name always resolves to the index that produced it.
/// `stypes.type_names()` cannot be used for this: the serializer leaves it empty
/// (structural_serialize.cpp:531), in which case `type_name()` only answers `t{idx}` — a name the
/// printer never issues.
///
/// The printer names only the indices it reached from the variable map, and that set can be
/// smaller than the container's live indices: `round_up_to_c_types` may replace a type with the
/// primitive it rounded to, and any child whose only edge was that type's
/// `colocated_struct_fields` is left live but unreachable. Walking the container instead would
/// ask the printer for the name of an index it never named, which is fatal
/// (`ext_type_name_at` unwraps).
///
/// Two indices may carry one name (a union's alternatives intern to a single CType,
/// c_type_printer.cpp:355-370); the first wins, which is enough because both describe the same
/// `CType`.
class NameIndex
{
public:
  explicit NameIndex(const trex::PrintableCTypes<trex::ExternalVariable> &printer)
  {
    for ( const auto &kv : printer.named_indices() )
      by_name_.emplace(kv.second, kv.first);
  }

  const Index *find(const std::string &name) const
  {
    auto it = by_name_.find(name);
    return it == by_name_.end() ? nullptr : &it->second;
  }

private:
  std::map<std::string, Index> by_name_;
};

/// Why a member cannot be represented, if it cannot.
enum class Unrepresentable
{
  No,          ///< IDA can hold this type
  Plain,       ///< gap of exactly the slot extent (void / code / undefinedN / self reference)
  Padding,     ///< gap of exactly the `padding[N]` width
  PointerToArrayOfUnknown, ///< `T[]*` where T is a referenced-but-never-defined aggregate
};

/// Byte size of a spelling, as far as it is statically known. `aggregate_sizes` holds the planned
/// aggregates' sizes; `pointer_size` the pipeline's pointer width.
std::optional<std::size_t> spelling_size(const std::string &spelling,
                                         const std::map<std::string, std::size_t> &aggregate_sizes,
                                         std::size_t pointer_size)
{
  if ( spelling.empty() || spelling == "void" )
    return std::nullopt;
  if ( const auto pad = padding_extent(spelling) )
    return pad;
  if ( const auto arr = fixed_array(spelling) )
  {
    const std::size_t elems = arr->second;
    const std::optional<std::size_t> elem = spelling_size(arr->first, aggregate_sizes, pointer_size);
    if ( !elem.has_value() || *elem == 0 )
      return std::nullopt;
    return elems * *elem;
  }
  const auto [base, stars] = split_stars(spelling);
  if ( stars > 0 )
    return pointer_size;
  if ( base == "code" )
    return pointer_size;
  if ( auto it = scalar_sizes().find(base); it != scalar_sizes().end() )
    return it->second;
  if ( auto it = aggregate_sizes.find(base); it != aggregate_sizes.end() )
    return it->second;
  return std::nullopt;
}

class Planner
{
public:
  Planner(const trex::SerializableStructuralTypes<trex::ExternalVariable> &stypes,
          const trex::PrintableCTypes<trex::ExternalVariable> &printer,
          std::size_t pointer_size)
    : stypes_(stypes),
      types_(stypes.types()),
      printer_(printer),
      names_(printer),
      pointer_size_(pointer_size)
  {
  }

  TypePlan run()
  {
    TypePlan plan;
    for ( const auto &entry : printer_.named_ctypes() )
    {
      const std::string &name = entry.first;
      const CType &ctype = *entry.second;
      if ( ctype.kind != CType::Kind::Struct && ctype.kind != CType::Kind::Union )
        continue;

      // A CType can exist without an owning index. The printer names the *array* `T[]` and the
      // element struct `T`, so the element's own name never gets an index: the array's index
      // owns it. The element's co-located fields are the array's index', so reading them from
      // there gives every member the width of the type that really sits at its offset.
      const Index *found = names_.find(name);
      bool have_canon = found != nullptr;
      Index canon;
      if ( have_canon )
      {
        canon = types_.get_canonical_index(*found);
      }
      else
      {
        const Index *array = names_.find(name + "[]");
        if ( array != nullptr )
        {
          canon = types_.get_canonical_index(*array);
          have_canon = true;
        }
      }

      PlannedAggregate agg;
      agg.name = name;
      agg.is_union = (ctype.kind == CType::Kind::Union);
      if ( have_canon )
      {
        const std::optional<AggregateSize> total = types_.get(canon).aggregate_size(types_, 64);
        agg.size_known = total.has_value() && total->kind == AggregateSize::Kind::Definite;
        agg.size = agg.size_known ? total->value : 0;
      }

      // The printer can spell the aggregate's own type as `padding[N]`, which claims N bytes for
      // the aggregate as a whole even when the field list reaches less far (an unsized trailing
      // member makes `aggregate_size` indefinite). That claim has to be in place before the slots
      // are computed, since a member's slot is bounded by the total.
      if ( !agg.is_union && !ctype.struct_fields.empty() )
      {
        if ( const auto claimed = padding_extent(ctype.struct_fields.front().second) )
        {
          if ( *claimed > agg.size )
          {
            agg.size = *claimed;
            agg.size_known = true;
          }
        }
      }

      if ( agg.is_union )
        plan_union(agg, ctype);
      else
        plan_struct(agg, ctype, canon, have_canon);

      // A stored CType can still have no members (a struct the printer named but never filled). An
      // empty aggregate has no usable size and would only clutter the library, so it is not planned.
      if ( agg.members.empty() )
        continue;

      if ( agg.size_known )
        known_sizes_.emplace(agg.name, agg.size);
      plan.aggregates.push_back(std::move(agg));
    }

    reconcile_members(plan.aggregates);
    order_aggregates(plan.aggregates);
    plan_variables(plan);
    plan.dropped_members = dropped_;
    plan.gap_members = gap_members_;
    return plan;
  }

private:
  void plan_struct(PlannedAggregate &agg, const CType &ctype, const Index &canon,
                   bool have_canon)
  {
    const auto &fields = ctype.struct_fields;
    if ( fields.empty() )
      return;

    // `struct_fields[0]` is the aggregate's own (offset 0) head type; the remaining entries are the
    // co-located fields, *by offset*. The printer drops self-referential fields from
    // `struct_fields` (c_type_printer.cpp:449-465), so the two lists are not the same length and a
    // positional mapping would read every member after a dropped field from the wrong type.
    // Without an owning index there is no structural type to read them from, and every member falls
    // back to its slot below.
    std::vector<Index> field_index(fields.size());
    std::vector<bool> have_field_index(fields.size(), false);
    if ( have_canon )
    {
      const auto &colocated = types_.get(canon).colocated_struct_fields;
      for ( std::size_t k = 1; k < fields.size(); ++k )
      {
        const auto it = colocated.find(fields[k].first);
        if ( it != colocated.end() )
        {
          field_index[k] = types_.get_canonical_index(it->second);
          have_field_index[k] = true;
        }
      }
    }

    // The head is the aggregate's own type, so it is as wide as the aggregate. A co-located field
    // that starts inside that width cannot coexist with it — IDA refuses the overlap, and upstream's
    // text output is already inconsistent there. The specific field is the more useful statement,
    // so the head is dropped and `reconcile_members` fills the bytes it would have covered.
    bool head_kept = true;
    if ( fields.size() > 1 && fields[1].first > 0 )
    {
      const std::optional<std::size_t> head_width =
        spelling_size(fields.front().second, known_sizes_, pointer_size_);
      if ( head_width.has_value() && fields[1].first < *head_width )
      {
        ++dropped_;
        head_kept = false;
      }
    }
    const std::size_t head_from = head_kept ? 0 : 1;

    for ( std::size_t k = head_from; k < fields.size(); ++k )
    {
      const std::size_t offset = fields[k].first;
      const std::string &spelling = fields[k].second;

      // The slot runs up to the next member, or to the aggregate's total when this is the last
      // one and that total is known.
      const std::size_t next_offset =
        (k + 1 < fields.size()) ? fields[k + 1].first : (agg.size_known ? agg.size : offset);
      const std::size_t slot_extent = next_offset > offset ? next_offset - offset : 0;

      // Per-member extent: the field's own observed size. For the head member that would be the
      // whole aggregate's observed size (it covers the colocated fields too), so its slot extent
      // is used instead. A field whose offset is not in `colocated_struct_fields` has no resolved
      // index, so it keeps its slot extent rather than reading some other type's width.
      std::size_t extent = slot_extent;
      if ( k != 0 && have_field_index[k] )
      {
        if ( const std::optional<std::size_t> observed = types_.get(field_index[k]).observed_size() )
          extent = *observed;
      }

      const Unrepresentable why = classify(spelling, agg.name);
      if ( why == Unrepresentable::Padding )
      {
        // `padding[N]`: N is authoritative, no differencing against the next member.
        const std::size_t gap_extent = *padding_extent(spelling);
        if ( gap_extent == 0 )
        {
          ++dropped_;
          continue;
        }
        // The gap covers the slot it occupies: a `padding[N]` that is smaller than the slot would
        // leave a hole in the aggregate. It never covers a sibling, though: the slot is bounded by
        // the next member.
        const std::size_t fitted = slot_extent != 0 ? slot_extent : gap_extent;
        agg.members.push_back(gap_member(spelling, offset, fitted));
        continue;
      }
      if ( why == Unrepresentable::PointerToArrayOfUnknown )
      {
        // `T[]*` is still a pointer, so its width is the pointer width even when the slot extent
        // came out unknown (the last member of an aggregate whose total size is unknown). A
        // zero-width gap would drop the field from the layout altogether. The gap covers the
        // slot it occupies, so no byte of the aggregate is left implicit.
        const std::size_t width = slot_extent != 0
                                    ? slot_extent
                                    : (extent != 0 ? extent : pointer_size_);
        agg.members.push_back(gap_member(spelling, offset, width));
        continue;
      }

      if ( std::optional<std::string> elem = unsized_array_base(spelling); elem.has_value() )
      {
        // An unsized array only has zero elements when nothing bounds it (it is the last member and
        // the aggregate size is unknown). The slot is what bounds it otherwise, so the element count
        // follows the slot rather than the element type's own width.
        const std::size_t arr_extent = slot_extent != 0 ? slot_extent : extent;
        agg.members.push_back(make_member(spelling, offset, arr_extent));
        agg.members.back().is_flexible_array = true;
        continue;
      }

      if ( why == Unrepresentable::Plain )
      {
        // Nothing unrepresentable gets a slot of its own: it merges into a gap over its slot. A
        // zero slot means a neighbour already sits at this offset (the head against the first
        // co-located field at 0 is the usual case), so the bytes are covered and only the marker
        // is lost.
        if ( slot_extent == 0 )
        {
          ++dropped_;
          continue;
        }
        agg.members.push_back(gap_member(spelling, offset, slot_extent));
        continue;
      }

      // A member cannot be installed without a width. The slot supplies it, and when the
      // aggregate's total is unknown the type itself can: a single-field aggregate is exactly that
      // case.
      std::size_t used_extent = extent;
      if ( used_extent == 0 )
      {
        if ( const auto sized = spelling_size(spelling, known_sizes_, pointer_size_) )
          used_extent = *sized;
        else
        {
          ++dropped_;
          continue;
        }
      }
      agg.members.push_back(make_member(spelling, offset, used_extent));
    }
  }

  /// Reconcile each struct's members now that every aggregate's size is known.
  ///
  /// Two things can be wrong with the printer's field list once widths are known:
  ///
  /// * a member can be shadowed. A type that is wider than its slot runs over the member after it,
  ///   which IDA refuses with "overlaps with other members". The earlier member wins and the
  ///   shadowed one is dropped; the head is handled the same way, but earlier, because it is the
  ///   aggregate's own type and is known to span the fields.
  /// * a member's slot can run past its own width. What the two leave uncovered is unobserved
  ///   bytes; record a gap there rather than leaving an implicit hole.
  ///
  /// This runs after planning so that a member typed by an aggregate planned later still resolves
  /// its width.
  void reconcile_members(std::vector<PlannedAggregate> &aggs)
  {
    for ( PlannedAggregate &agg : aggs )
    {
      // A union needs neither: every alternative starts at 0, the union is already as wide as its
      // widest alternative, and a member at a non-zero offset is invalid in a union.
      if ( agg.is_union )
        continue;

      // Pass 1: decide which members survive. A member that starts inside the width of one already
      // kept is shadowed — the printer's head is the aggregate itself and spans co-located fields,
      // and a member whose type is wider than its slot runs over its successor.
      std::vector<PlannedMember> kept;
      kept.reserve(agg.members.size());
      std::size_t covered_end = 0;
      for ( const PlannedMember &m : agg.members )
      {
        if ( m.offset < covered_end )
        {
          ++dropped_; // shadowed by an earlier member
          continue;
        }
        std::size_t own = m.extent;
        if ( !m.is_gap && !m.is_flexible_array )
        {
          if ( const auto sized = spelling_size(m.type_spelling, known_sizes_, pointer_size_) )
            own = *sized;
        }
        covered_end = std::max(covered_end, m.offset + own);
        kept.push_back(m);
      }
      if ( kept.empty() )
      {
        agg.members.clear();
        continue;
      }

      // Pass 2: every gap between two survivors (and before the first, when the head was dropped)
      // becomes a gap member, so no byte of the aggregate is left implicit.
      std::vector<PlannedMember> filled;
      filled.reserve(kept.size() * 2);
      if ( kept.front().offset > 0 )
        filled.push_back(gap_member(std::string("void"), 0, kept.front().offset));

      for ( std::size_t i = 0; i < kept.size(); ++i )
      {
        const PlannedMember &m = kept[i];
        const std::size_t next =
          (i + 1 < kept.size()) ? kept[i + 1].offset : (agg.size_known ? agg.size : m.offset);

        // A gap stands for the bytes it covers, so it spans the slot it occupies: a gap that is
        // narrower than its slot would leave a hole in the aggregate.
        PlannedMember member = m;
        if ( member.is_gap && next > member.offset )
          member.extent = next - member.offset;
        filled.push_back(member);

        const std::size_t own_end = member.offset + (member.is_gap || member.is_flexible_array
                                                        ? member.extent
                                                        : spelling_size(member.type_spelling,
                                                                        known_sizes_,
                                                                        pointer_size_)
                                                            .value_or(member.extent));
        if ( next > own_end )
          filled.push_back(gap_member(member.type_spelling, own_end, next - own_end));
      }

      // A total smaller than one of its own members is not trustworthy: the member's type is what
      // was observed, and IDA sizes a struct from its members.
      if ( agg.size_known && covered_end > agg.size )
        agg.size_known = false;

      agg.members = std::move(filled);
    }
  }

  void plan_union(PlannedAggregate &agg, const CType &ctype)
  {
    // Every alternative starts at offset 0. A representable alternative covers its own width; a
    // gap alternative covers the union's bytes, because that is all we know about what it stands
    // for (`padding[N]` is the exception: N is authoritative).
    std::vector<PlannedMember> alternatives;
    alternatives.reserve(ctype.union_members.size());

    for ( std::size_t i = 0; i < ctype.union_members.size(); ++i )
    {
      const std::string &spelling = ctype.union_members[i];
      const Unrepresentable why = classify(spelling, agg.name);

      PlannedMember m;
      m.type_spelling = spelling;
      m.name = "alt_" + std::to_string(i);
      m.offset = 0;
      if ( printer_.ctype_at(spelling) != nullptr )
        m.ctype_name = spelling;
      m.is_gap = (why != Unrepresentable::No);

      if ( why == Unrepresentable::Padding )
        m.extent = *padding_extent(spelling);
      else if ( !m.is_gap )
      {
        if ( const std::optional<std::size_t> sz =
               spelling_size(spelling, known_sizes_, pointer_size_) )
          m.extent = *sz;
      }
      alternatives.push_back(std::move(m));
    }

    std::size_t max_representable = 0;
    for ( const PlannedMember &m : alternatives )
      if ( !m.is_gap )
        max_representable = std::max(max_representable, m.extent);
    // The union is as wide as its widest alternative. A gap alternative stands for the whole
    // union, so it has to span it.
    const std::size_t union_size = std::max(max_representable, agg.size_known ? agg.size : 0);

    std::vector<PlannedMember> kept;
    kept.reserve(alternatives.size());
    std::vector<PlannedMember> gaps;
    for ( PlannedMember &m : alternatives )
    {
      if ( !m.is_gap )
      {
        kept.push_back(std::move(m));
        continue;
      }
      if ( m.extent == 0 ) // not a `padding[N]`: the gap spans the whole union
        m.extent = union_size;
      else // a `padding[N]` alternative: the gap still has to cover the whole union
        m.extent = std::max(m.extent, union_size);
      if ( m.extent == 0 )
      {
        ++dropped_;
        continue;
      }
      m.name = "gap_" + m.name;
      ++gap_members_;
      gaps.push_back(std::move(m));
    }
    // The gap alternative goes last: it is sized to the union it stands for, and the union's width
    // is only known once its other alternatives are in place.
    kept.insert(kept.end(), gaps.begin(), gaps.end());
    agg.members = std::move(kept);
  }

  Unrepresentable classify(const std::string &spelling, const std::string &self) const
  {
    if ( spelling == "code" )
      return Unrepresentable::Plain;
    if ( padding_extent(spelling).has_value() )
      return Unrepresentable::Padding;
    if ( const auto [base, stars] = split_stars(spelling); stars == 0 )
    {
      if ( base == "void" || base == "undefined" || base == "undefined1" || base == "undefined2"
           || base == "undefined4" || base == "undefined8" || base == "int256_t"
           || base == "uint256_t" )
        return Unrepresentable::Plain;
      if ( base == self )
        return Unrepresentable::Plain; // by-value self reference (TERR_NESTED)
    }
    // `T[]*`: a pointer to an array of T. Same width as `T*`, but the pointee may be an aggregate
    // the printer referenced and never defined (c_type_printer.cpp:419-437).
    {
      std::string base = spelling;
      bool starred = false;
      while ( !base.empty() && base.back() == '*' )
      {
        base.pop_back();
        starred = true;
      }
      if ( starred )
      {
        while ( !base.empty() && base.back() == ' ' )
          base.pop_back();
        const size_t bracket = base.find("[]");
        if ( bracket != std::string::npos && bracket + 2 == base.size() )
        {
          const std::string elem = base.substr(0, bracket);
          if ( printer_.ctype_at(elem) == nullptr && scalar_sizes().count(elem) == 0 )
            return Unrepresentable::PointerToArrayOfUnknown;
        }
      }
    }
    return Unrepresentable::No;
  }

  PlannedMember make_member(const std::string &spelling, std::size_t offset, std::size_t extent) const
  {
    PlannedMember m;
    m.type_spelling = spelling;
    m.name = "field_" + std::to_string(offset);
    m.offset = offset;
    m.extent = extent;
    if ( printer_.ctype_at(spelling) != nullptr )
      m.ctype_name = spelling;
    return m;
  }

  PlannedMember gap_member(const std::string &spelling, std::size_t offset,
                           std::size_t extent)
  {
    PlannedMember m = make_member(spelling, offset, extent);
    m.name = "gap_" + m.name;
    m.is_gap = true;
    ++gap_members_;
    return m;
  }

  /// Aggregates in creation order: anything referenced by value precedes its referrer. Pointer
  /// references do not constrain the order — every aggregate has a forward declaration by the
  /// time the members are added. Ties (and cycles) break on the name, ascending.
  void order_aggregates(std::vector<PlannedAggregate> &aggs) const
  {
    std::map<std::string, std::size_t> position;
    for ( std::size_t i = 0; i < aggs.size(); ++i )
      position.emplace(aggs[i].name, i);

    std::vector<std::vector<std::size_t>> dependents(aggs.size());
    std::vector<std::size_t> indegree(aggs.size(), 0);
    for ( std::size_t i = 0; i < aggs.size(); ++i )
    {
      std::set<std::size_t> refs;
      for ( const PlannedMember &m : aggs[i].members )
      {
        std::string base = m.type_spelling;
        while ( !base.empty() && base.back() == '*' )
          base.pop_back();
        while ( !base.empty() && base.back() == ' ' )
          base.pop_back();
        const size_t bracket = base.find('[');
        if ( bracket != std::string::npos )
          base = base.substr(0, bracket);
        if ( m.is_gap )
          continue;
        auto it = position.find(base);
        if ( it != position.end() && it->second != i )
          refs.insert(it->second);
      }
      for ( std::size_t r : refs )
      {
        dependents[r].push_back(i);
        ++indegree[i];
      }
    }

    std::set<std::pair<std::string, std::size_t>> ready;
    for ( std::size_t i = 0; i < aggs.size(); ++i )
      if ( indegree[i] == 0 )
        ready.emplace(aggs[i].name, i);

    std::vector<std::size_t> order;
    order.reserve(aggs.size());
    while ( !ready.empty() )
    {
      const std::size_t i = ready.begin()->second;
      ready.erase(ready.begin());
      order.push_back(i);
      for ( std::size_t d : dependents[i] )
        if ( --indegree[d] == 0 )
          ready.emplace(aggs[d].name, d);
    }
    // A cycle (a type that contains itself by value would be a gap, so this is only reachable
    // through an unrepresentable-by-value edge): keep the rest in name order.
    if ( order.size() != aggs.size() )
    {
      std::set<std::size_t> placed(order.begin(), order.end());
      for ( std::size_t i = 0; i < aggs.size(); ++i )
        if ( placed.count(i) == 0 )
          order.push_back(i);
    }

    std::vector<PlannedAggregate> sorted;
    sorted.reserve(aggs.size());
    for ( std::size_t i : order )
      sorted.push_back(std::move(aggs[i]));
    aggs = std::move(sorted);
  }

  void plan_variables(TypePlan &plan) const
  {
    for ( const auto &entry : stypes_.var_type_iter() )
    {
      PlannedVariable v;
      v.name = entry.first.name;
      v.spelling = printer_.ext_type_name_at(entry.second);
      v.has_type_info = has_type_information(v.spelling);
      plan.variable_types.push_back(std::move(v));
    }
  }

  const trex::SerializableStructuralTypes<trex::ExternalVariable> &stypes_;
  const trex::Container<StructuralType> &types_;
  const trex::PrintableCTypes<trex::ExternalVariable> &printer_;
  NameIndex names_;
  std::size_t pointer_size_ = 8;
  std::map<std::string, std::size_t> known_sizes_;
  std::size_t dropped_ = 0;
  std::size_t gap_members_ = 0;
};

} // namespace

bool has_type_information(const std::string &spelling)
{
  return !(spelling.empty() || spelling == "void" || spelling.rfind("undefined", 0) == 0
           || spelling.rfind("padding", 0) == 0);
}

TypePlan build_plan(const trex::SerializableStructuralTypes<trex::ExternalVariable> &stypes,
                    const trex::PrintableCTypes<trex::ExternalVariable> &printer,
                    std::size_t pointer_size)
{
  Planner planner(stypes, printer, pointer_size);
  return planner.run();
}

} // namespace trexida::plan