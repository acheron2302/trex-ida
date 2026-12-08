// Implementation of trexida::ida_types — see ida_types.hpp.
//
// Emission sequence per run:
//   1. a forward declaration for every aggregate, so that every by-name reference below resolves
//      and a self-referential type terminates;
//   2. per aggregate: an anonymous UDT (not a typeref - `calc_udt_aligns` and `set_struct_size`
//      refuse to work on typerefs), its members at the offsets the analysis recovered, and
//      `set_named_type(..., NTF_REPLACE)`.

#include "ida_types.hpp"

// C++/STL FIRST (mirror plugin.cpp): the IDA SDK shadows C library names the STL headers use.
#include <algorithm>
#include <cstddef>
#include <cstdlib>
#include <map>
#include <string>
#include <vector>

#include <typeinf.hpp>

namespace trexida::ida_types
{

namespace
{

using trexida::plan::PlannedAggregate;
using trexida::plan::PlannedMember;
using trexida::plan::TypePlan;

/// The C spellings `builtin_to_printable` produces (c_types.cpp:108) that map onto a stock IDA
/// type. Everything else TRex prints is either an aggregate name, a pointer, an array, one of the
/// `padding[N]` / `code` forms, or a placeholder the planner already turned into a gap.
const std::map<std::string, type_t> &builtin_types()
{
  static const std::map<std::string, type_t> types = {
    { "bool", BTF_BOOL },
    { "char", BTF_CHAR },
    { "unsigned char", BTF_UCHAR },
    // No stock wchar in this SDK's stock_type_id_t; a 16-bit integer is the same storage.
    { "wchar_t", BTF_INT16 },
    { "int8_t", BTF_INT8 },
    { "uint8_t", BTF_UINT8 },
    { "int16_t", BTF_INT16 },
    { "uint16_t", BTF_UINT16 },
    { "int32_t", BTF_INT32 },
    { "uint32_t", BTF_UINT32 },
    { "int64_t", BTF_INT64 },
    { "uint64_t", BTF_UINT64 },
    { "int128_t", BTF_INT128 },
    { "uint128_t", BTF_UINT128 },
    { "float", BTF_FLOAT },
    { "double", BTF_DOUBLE },
    { "long double", BTF_LDOUBLE },
  };
  return types;
}

const PlannedAggregate *find_aggregate(const TypePlan &plan, const std::string &name)
{
  for ( const PlannedAggregate &a : plan.aggregates )
    if ( a.name == name )
      return &a;
  return nullptr;
}

/// `padding[N]` -> N, otherwise 0.
std::size_t padding_width(const std::string &spelling)
{
  const std::string prefix = "padding[";
  if ( spelling.size() <= prefix.size() + 1 || spelling.rfind(prefix, 0) != 0
       || spelling.back() != ']' )
    return 0;
  const std::string digits =
    spelling.substr(prefix.size(), spelling.size() - prefix.size() - 1);
  if ( digits.find_first_not_of("0123456789") != std::string::npos )
    return 0;
  return (std::size_t)strtoull(digits.c_str(), nullptr, 10);
}

/// `T[N]` -> N, otherwise 0 (0 also means "not a fixed array").
std::size_t fixed_array_count(const std::string &spelling, std::string *elem)
{
  if ( spelling.empty() || spelling.back() != ']' )
    return 0;
  const size_t open = spelling.find('[');
  if ( open == std::string::npos )
    return 0;
  const std::string digits = spelling.substr(open + 1, spelling.size() - open - 2);
  if ( digits.empty() || digits.find_first_not_of("0123456789") != std::string::npos )
    return 0;
  *elem = spelling.substr(0, open);
  return (std::size_t)strtoull(digits.c_str(), nullptr, 10);
}

/// A byte blob of `width` bytes - the only remaining "we know the size but not the type".
bool byte_array(std::size_t width, tinfo_t *out)
{
  out->create_array(tinfo_t(BTF_BYTE), (uint32)(width != 0 ? width : 1));
  return true;
}

/// Resolve a bare aggregate name (no pointer, no array) to an unresolved typeref. `resolve=false`
/// keeps it a reference, which is what lets mutually referential structs terminate.
bool resolve_aggregate(til_t *til, const TypePlan &plan, const std::string &name, tinfo_t *out)
{
  const PlannedAggregate *agg = find_aggregate(plan, name);
  if ( agg == nullptr )
    return false;
  return out->get_named_type(til, name.c_str(),
                             agg->is_union ? BTF_UNION : BTF_STRUCT, /*resolve=*/false);
}

/// Whether `spelling` bottoms out in something the plan or the builtins actually know.
///
/// Used to tell a real element type from one that `resolve_spelling` would only satisfy with its
/// byte-blob fallback, which would otherwise turn `T[]*` into `_BYTE (*)[1]`.
bool is_known_spelling(const TypePlan &plan, const std::string &spelling)
{
  if ( spelling.empty() )
    return false;
  if ( spelling == "void" || spelling == "code" )
    return true;
  std::string s = spelling;
  if ( s.back() == '*' )
  {
    s.pop_back();
    while ( !s.empty() && s.back() == ' ' )
      s.pop_back();
    return is_known_spelling(plan, s);
  }
  std::string elem;
  if ( fixed_array_count(s, &elem) != 0 )
    return is_known_spelling(plan, elem);
  if ( s.size() > 2 && s.compare(s.size() - 2, 2, "[]") == 0 )
    return is_known_spelling(plan, s.substr(0, s.size() - 2));
  return find_aggregate(plan, s) != nullptr || builtin_types().count(s) != 0;
}

/// Resolve one spelling into `out`. `width` is only consulted for the forms whose length is not
/// written in the spelling: `T[]` and anything that ends up unknown.
bool resolve_spelling(til_t *til, const TypePlan &plan, const std::string &spelling,
                      std::size_t width, tinfo_t *out)
{
  if ( spelling.empty() || spelling == "void" )
    return false;

  // `padding[N]`: exactly N bytes, whatever the surrounding members look like.
  if ( const std::size_t n = padding_width(spelling); n != 0 )
    return byte_array(n, out);

  // Pointers: strip the stars, resolve the base, and rebuild one pointer per star. A base that is
  // `code` (Ghidra's executable-code type) or a name that is not a planned aggregate becomes
  // `void*` - a pointer stays a pointer whatever it points at.
  if ( spelling.back() == '*' )
  {
    std::string base = spelling;
    std::size_t stars = 0;
    while ( !base.empty() && base.back() == '*' )
    {
      base.pop_back();
      ++stars;
    }
    while ( !base.empty() && base.back() == ' ' )
      base.pop_back();

    tinfo_t pointee;
    bool resolved = false;
    if ( base != "code" && base != "void" )
    {
      std::string elem;
      if ( const std::size_t n = fixed_array_count(base, &elem); n != 0 )
      {
        // `T[N]*` points at an array of N, not at one T: keep the extent. An unknown element keeps
        // the extent as a byte blob instead of collapsing to `void *`.
        tinfo_t element;
        if ( is_known_spelling(plan, elem) && resolve_spelling(til, plan, elem, 0, &element) )
          resolved = pointee.create_array(element, (uint32)n);
        else
          resolved = byte_array(n, &pointee);
      }
      else if ( base.size() > 2 && base.compare(base.size() - 2, 2, "[]") == 0 )
      {
        // A pointer to an array of an *unknown* element is still just a pointer. Without this
        // check the blob fallback inside `resolve_spelling` would succeed and make it a pointer to
        // a one-byte array.
        const std::string inner = base.substr(0, base.size() - 2);
        if ( is_known_spelling(plan, inner) )
          resolved = resolve_spelling(til, plan, inner, 0, &pointee);
      }
      else if ( resolve_aggregate(til, plan, base, &pointee) )
        resolved = true;
      else if ( auto it = builtin_types().find(base); it != builtin_types().end() )
      {
        pointee = tinfo_t(it->second);
        resolved = true;
      }
    }
    if ( !resolved )
      pointee = tinfo_t(BTF_VOID);
    // `tinfo_t::create_ptr` *replaces* the type it is called on, so the pointer levels must be
    // built one at a time: creating every level on the same object would leave a single pointer
    // behind and install `T*` for a `T**`.
    tinfo_t cur = pointee;
    for ( std::size_t i = 0; i < stars; ++i )
    {
      tinfo_t next;
      if ( !next.create_ptr(cur) )
        return false;
      cur = next;
    }
    *out = cur;
    return true;
  }

  // `T[N]`.
  {
    std::string elem;
    if ( const std::size_t n = fixed_array_count(spelling, &elem); n != 0 )
    {
      tinfo_t base;
      if ( resolve_spelling(til, plan, elem, 0, &base) )
        return out->create_array(base, (uint32)n);
      return byte_array(n, out);
    }
  }

  // `T[]`: the element count is not in the spelling, so it comes from the observed width when
  // that divides evenly, and from a byte blob when it does not. An element that is not a known
  // type keeps its bytes but not its shape: `_BYTE[N][1]` would be a needless indirection.
  if ( spelling.size() > 2 && spelling.compare(spelling.size() - 2, 2, "[]") == 0 )
  {
    const std::string inner = spelling.substr(0, spelling.size() - 2);
    tinfo_t base;
    if ( is_known_spelling(plan, inner) && resolve_spelling(til, plan, inner, 0, &base) )
    {
      const std::size_t elem_size = base.get_size();
      if ( elem_size != 0 && width != 0 && width % elem_size == 0 )
        return out->create_array(base, (uint32)(width / elem_size));
    }
    return byte_array(width, out);
  }

  // `code` is Ghidra's executable-code type. It has no C-level counterpart, but an address to code
  // is an address: `void*` keeps the width honest. (Inside an aggregate the planner has already
  // turned it into a gap member; this only applies to a variable typed `code`.)
  if ( spelling == "code" )
    return out->create_ptr(tinfo_t(BTF_VOID));

  if ( auto it = builtin_types().find(spelling); it != builtin_types().end() )
  {
    *out = tinfo_t(it->second);
    return true;
  }

  if ( resolve_aggregate(til, plan, spelling, out) )
    return true;

  // `code`, a 256-bit integer, anything else: the width is known, the type is not.
  return byte_array(width, out);
}

/// The member type for one planned member. Gap members are a byte array of exactly their extent
/// carrying TAFLD_GAP; a flexible array member is an element type with zero elements.
bool build_member_type(til_t *til, const TypePlan &plan, const PlannedMember &m, tinfo_t *out)
{
  if ( m.is_gap )
    return byte_array(m.extent, out);

  if ( m.is_flexible_array )
  {
    const std::string &spelling = m.type_spelling;
    if ( spelling.size() <= 2 || spelling.compare(spelling.size() - 2, 2, "[]") != 0 )
      return false;
    // A width is known when something sits after the member (or the aggregate has a size): let the
    // ordinary `T[]` path derive the element count from it. Only a genuinely unbounded member
    // stays a zero-element array.
    if ( m.extent != 0 )
      return resolve_spelling(til, plan, spelling, m.extent, out);
    tinfo_t elem;
    if ( !resolve_spelling(til, plan, spelling.substr(0, spelling.size() - 2), 0, &elem) )
      return false;
    return out->create_array(elem, /*nelems=*/0);
  }

  return resolve_spelling(til, plan, m.type_spelling, m.extent, out);
}

/// Add one member at `offset` bytes. `udm_t::offset` / `udm_t::size` are in BITS, while the plan
/// works in bytes.
tinfo_code_t add_member(tinfo_t &tif, const PlannedMember &m, tinfo_t *member_type,
                        std::size_t *normalized)
{
  if ( !m.is_gap )
    return tif.add_udm(m.name.c_str(), *member_type, m.offset * 8, ETF_NO_SAVE);

  udm_t udm(m.name.c_str(), *member_type, m.offset * 8);
  udm.size = m.extent * 8;
  udm.tafld_bits |= TAFLD_GAP;
  tinfo_code_t rc = tif.add_udm(udm, ETF_NO_SAVE);
  if ( rc == TERR_OK )
    return rc;

  // The SDK documents TAFLD_GAP but not exactly what makes the kernel reject one (TERR_BAD_GAP).
  // Retry once as a plain byte array of the same width: the bytes keep their place, only the
  // "this is padding" decoration is lost.
  udm.tafld_bits &= ~(uint32)TAFLD_GAP;
  rc = tif.add_udm(udm, ETF_NO_SAVE);
  if ( rc == TERR_OK )
    ++*normalized;
  return rc;
}

} // namespace

EmitStats emit_local_types(til_t *til, const TypePlan &plan)
{
  EmitStats stats;
  if ( plan.aggregates.empty() )
    return stats;

  begin_type_updating(UTP_STRUCT);

  // The kernel stays in the type-updating state until end_type_updating() is called, so an
  // exception escaping this function (a failed allocation, a copy that throws) would leave IDA in
  // that state for the rest of the session. The guard closes it on every exit path.
  struct TypeUpdatingGuard
  {
    ~TypeUpdatingGuard() { end_type_updating(UTP_STRUCT); }
  } type_updating_guard;

  // 1. Every aggregate exists (even if only as an empty forward declaration) before any member is
  //    added, so a reference from one type to another always resolves and a cycle terminates.
  for ( const PlannedAggregate &agg : plan.aggregates )
  {
    tinfo_t fwd;
    const tinfo_code_t rc = fwd.create_forward_decl(
      til, agg.is_union ? BTF_UNION : BTF_STRUCT, agg.name.c_str(), NTF_REPLACE);
    if ( rc != TERR_OK )
    {
      ++stats.failed_types;
      stats.failures.push_back(agg.name + ": forward declaration failed ("
                               + tinfo_errstr(rc) + ")");
    }
  }

  for ( const PlannedAggregate &agg : plan.aggregates )
  {
    // 2. An anonymous UDT: `calc_udt_aligns` / `set_struct_size` work on one but not on a
    //    typeref, and the name only has to be attached at the very end.
    tinfo_t tif;
    if ( !tif.create_udt(agg.is_union) )
    {
      ++stats.failed_types;
      stats.failures.push_back(agg.name + ": could not create the type");
      continue;
    }

    // 3. Fixed layout for structs: TRex offsets are observed bytes and need not match natural
    //    alignment. Unions are never fixed (TAUDT_FIXED cannot be set for them) and need no
    //    offsets, since every alternative starts at 0.
    if ( !agg.is_union )
      tif.set_fixed_struct(true);

    // The members as they are actually installed: (offset, size). The coverage of the aggregate is
    // checked against these, not against the plan: a member's type can be narrower than the plan
    // assumed (a union's planned size and its installed size differ), and the difference has to
    // become an explicit gap rather than an implicit hole.
    std::vector<std::pair<std::size_t, std::size_t>> installed;

    for ( std::size_t mi = 0; mi < agg.members.size(); ++mi )
    {
      const PlannedMember &m = agg.members[mi];
      // The slot a member occupies runs up to the next member (or to the aggregate's size).
      std::size_t slot_end = m.offset + m.extent;
      if ( mi + 1 < agg.members.size() && agg.members[mi + 1].offset > m.offset )
        slot_end = agg.members[mi + 1].offset;
      else if ( agg.size_known && agg.size > m.offset )
        slot_end = agg.size;
      // IDA treats a zero-bit member as a malformed layout; the member also carries no byte, so
      // dropping it cannot uncover any part of the aggregate.
      if ( m.extent == 0 )
      {
        ++stats.dropped_members;
        continue;
      }
      // A union's gap alternative stands for the whole union, whose width is only known once the
      // other alternatives are in place: size it to the union itself.
      if ( agg.is_union && m.is_gap )
      {
        const std::size_t union_width = (std::size_t)tif.get_size();
        PlannedMember gap = m;
        gap.extent = union_width > 0 ? union_width : m.extent;
        tinfo_t blob;
        if ( byte_array(gap.extent, &blob)
             && add_member(tif, gap, &blob, &stats.normalized_alternatives) == TERR_OK )
        {
          ++stats.gap_members;
          installed.emplace_back(gap.offset, gap.extent);
          continue;
        }
      }
      // Install a member, or - when the kernel refuses it - an opaque gap over the same slot, so
      // that no byte of the aggregate is left implicit.
      auto install_gap = [&](std::size_t extent) -> bool
      {
        if ( extent == 0 )
          return false;
        PlannedMember gap = m;
        gap.name = "gap_" + m.name;
        gap.is_gap = true;
        gap.is_flexible_array = false;
        gap.extent = extent;
        tinfo_t blob;
        if ( !byte_array(gap.extent, &blob) )
          return false;
        return add_member(tif, gap, &blob, &stats.normalized_alternatives) == TERR_OK;
      };
      tinfo_t member_type;
      if ( !build_member_type(til, plan, m, &member_type) || member_type.empty() )
      {
        ++stats.dropped_members;
        stats.failures.push_back(agg.name + "." + m.name + ": no type for `"
                                 + m.type_spelling + "`");
        if ( install_gap(slot_end - m.offset) )
        {
          ++stats.gap_members;
          installed.emplace_back(m.offset, slot_end - m.offset);
          continue;
        }
        continue;
      }
      const tinfo_code_t add_rc =
          add_member(tif, m, &member_type, &stats.normalized_alternatives);
      if ( add_rc != TERR_OK )
      {
        // The kernel can reject a member outright. A by-value cycle is the usual reason
        // (`TERR_NESTED`): a struct that reaches itself through by-value members has no finite C
        // layout. Keep the bytes in place as an opaque gap rather than leaving a hole, which is
        // also what a direct self-reference already becomes in the plan.
        if ( !m.is_gap && install_gap(slot_end - m.offset) )
        {
          ++stats.gap_members;
          installed.emplace_back(m.offset, slot_end - m.offset);
          continue;
        }
        ++stats.dropped_members;
        stats.failures.push_back(agg.name + "." + m.name + " (off " + std::to_string(m.offset)
                                 + ", " + std::to_string(m.extent) + " byte(s)): member rejected ("
                                 + tinfo_errstr(add_rc) + ")");
        continue;
      }
      if ( m.is_gap )
        ++stats.gap_members;
      installed.emplace_back(m.offset, (std::size_t)member_type.get_size());
    }

    // Every byte of the aggregate has to belong to a member. The plan's sizes are not always the
    // sizes the members end up with (a union's planned size and its installed size differ), so
    // the coverage is checked against what was installed and the holes become explicit gaps.
    if ( !agg.is_union )
    {
      std::sort(installed.begin(), installed.end());
      std::size_t cursor = 0;
      std::size_t end = agg.size_known ? agg.size : 0;
      for ( const std::pair<std::size_t, std::size_t> &member : installed )
      {
        if ( member.first > cursor )
        {
          PlannedMember gap;
          gap.name = "gap_field_" + std::to_string(cursor);
          gap.type_spelling = "void";
          gap.offset = cursor;
          gap.extent = member.first - cursor;
          gap.is_gap = true;
          tinfo_t blob;
          if ( byte_array(gap.extent, &blob)
               && add_member(tif, gap, &blob, &stats.normalized_alternatives) == TERR_OK )
            ++stats.gap_members;
        }
        cursor = std::max(cursor, member.first + member.second);
      }
      if ( end > cursor )
      {
        PlannedMember gap;
        gap.name = "gap_field_" + std::to_string(cursor);
        gap.type_spelling = "void";
        gap.offset = cursor;
        gap.extent = end - cursor;
        gap.is_gap = true;
        tinfo_t blob;
        if ( byte_array(gap.extent, &blob)
             && add_member(tif, gap, &blob, &stats.normalized_alternatives) == TERR_OK )
          ++stats.gap_members;
      }
    }

    // 4. Recalculate the field alignments from the members that are now there (an anonymous type,
    //    not a typeref). SUDT_GAPS is deliberately not passed: the gap members are already
    //    explicit, and letting the kernel insert more would duplicate them.
    // Unions carry no offsets (every alternative is at 0) and the kernel derives their alignment
    // from the widest alternative; asking it to recalculate fails on them and the result is already
    // correct, so it is only asked for structs.
    if ( !agg.is_union && !tif.calc_udt_aligns(SUDT_ALIGN) )
      stats.failures.push_back(agg.name + ": could not recalculate the member alignments");

    // 5. The observed total, when there is one. A rejection here is recorded, not fatal: the
    //    members and their offsets are already installed.
    if ( !agg.is_union && agg.size_known )
    {
      const tinfo_code_t rc = tif.set_struct_size(agg.size);
      if ( rc != TERR_OK )
        stats.failures.push_back(agg.name + ": could not set the struct size ("
                                 + tinfo_errstr(rc) + ")");
    }

    // 6. Publish. NTF_REPLACE makes a re-run of the same reconstruction idempotent; NTF_NO_NAMECHK
    //    is deliberately not passed, so a name IDA dislikes is reported instead of forced in.
    const tinfo_code_t rc = tif.set_named_type(til, agg.name.c_str(), NTF_REPLACE);
    if ( rc == TERR_OK )
      ++stats.created_types;
    else
    {
      ++stats.failed_types;
      stats.failures.push_back(agg.name + ": " + tinfo_errstr(rc));
    }
  }

  return stats;
}

bool build_variable_type(til_t *til, const TypePlan &plan, const std::string &spelling,
                         std::size_t width, tinfo_t *out)
{
  if ( width == 0 )
    return false;
  tinfo_t tif;
  if ( !resolve_spelling(til, plan, spelling, width, &tif) || tif.empty() )
    return false;
  *out = tif;
  return true;
}

} // namespace trexida::ida_types