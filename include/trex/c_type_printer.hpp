// Printable C-like type representation for structural types.
//
// Port of `third_party/trex/trex/src/c_type_printer.rs` (645 lines).
//
// Faithfulness:
//   * The output text format is the source of the differential test's `c-like` bytes.
//     The text emitted by `PrintableCTypes::to_string()` matches upstream line-for-
//     line; comments first (`// var : type`), then a BFS of union/struct/unsized-array
//     type declarations in stable order, terminated by struct/union closing braces.
//   * `RoundedTypeUnionMember` is a private internal type that flattens the
//     `RoundedIdx` set into printable forms: a single primitive, a pointer (with the
//     pointee resolved to a string), `code`, or a `padding[N]` byte count.
//   * `TypeNameStream` is a tiny "fresh name" generator producing `t1`, `t2`, … in
//     issue order. The stream is local to each `PrintableCTypes` instance.
//   * The `formatted_types_for(name, separated_unions)` helper recursively walks the
//     graph of `CType` definitions and returns one string per "exploded" form (when
//     `separated_unions` is true, a union's alternatives each yield a separate
//     result; otherwise they remain joined).

#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <trex/c_types.hpp>
#include <trex/containers.hpp>
#include <trex/joinable_container.hpp>
#include <trex/serialize_structural.hpp>
#include <trex/structural.hpp>
#include <trex/type_rounding.hpp>

namespace trex {

// ---------------------------------------------------------------------------
// PrintableCTypes
// ---------------------------------------------------------------------------

/// A printable C-like type representation for structural types.
template <class ExtVar>
class PrintableCTypes
{
  static_assert(std::is_default_constructible<ExtVar>::value || true,
                "ExtVar is used opaquely through serialization hooks.");

public:
  using ExtVarType = ExtVar;

  /// Obtain printable C types from serializable structural types. Mirrors upstream
  /// `PrintableCTypes::new`. The structural types are rounded to C primitives here
  /// (via `round_up` with the standard C primitive set), then traversed once to
  /// populate `external_type_name_` and `ctypes_`.
  explicit PrintableCTypes(const SerializableStructuralTypes<ExtVar> &stypes);

  /// Get the external type name for an index (the public read-only view).
  ///
  /// Mirrors upstream `ext_type_name_at`, which unwraps the name and therefore panics for an
  /// index the printer never named. Callers that walk a container rather than the variable map
  /// must use `named_indices()` instead: the printer names only the indices it reached, and
  /// rounding can leave a live index unnamed (see `named_indices`).
  std::string ext_type_name_at(Index idx) const;

  /// Every index the printer named, with the name it gave it. The key is the canonical index,
  /// the value the external type name (`t1`, `uint32_t`, `t1*`, ...).
  ///
  /// The printer names the indices it walks from the variable map, so this is a subset of the
  /// container's live indices: `round_up_to_c_types` replaces a type with the primitive it
  /// rounded to, which drops that type's `colocated_struct_fields` edges, and the children left
  /// behind stay live in the container while the printer never reaches them. Use this map to ask
  /// "what is this index called?" without tripping over an index that has no name.
  ///
  /// Valid for the lifetime of this printer.
  const std::map<Index, std::string> &named_indices() const;

  /// The CType stored under `name`, or nullptr when the printer never stored one (a builtin
  /// spelling such as `uint32_t`, `code`, `padding[N]`, or a pointer spelling such as `t1*`).
  /// Valid for the lifetime of this printer.
  const CType *ctype_at(const std::string &name) const;

  /// Every stored CType, keyed by name. Iteration order is `std::map` order over names and is
  /// NOT an output ordering.
  const std::map<std::string, const CType *> &named_ctypes() const;

  /// The printed C-like output as a single string. This is the upstream `Display`
  /// impl; callers (the plugin chooser, the e2e test, the CLI) read the whole blob.
  std::string to_string() const;

  /// Upstream `formatted_types_for` — recursively expand `type_name` and return one
  /// string per "exploded" form (when `separated_unions` is true, a union's
  /// alternatives each yield a separate result; otherwise they remain joined).
  std::vector<std::string> formatted_types_for(const std::string &type_name,
                                               bool separated_unions) const;

private:
  /// Internal only. Returns the external type name for the type at `idx`, setting it
  /// up on demand. Mirrors upstream `external_type_name_at` (lines 82-264).
  std::string external_type_name_at(Index idx);

  /// Internal: recursive helper for `formatted_types_for` (mirrors upstream
  /// `internal_formatted_types_for` lines 324-480).
  std::vector<std::string>
  internal_formatted_types_for(const std::string &typ,
                                std::set<std::string> *visited,
                                size_t fuel,
                                bool separated_unions) const;

  std::string new_type_name();

  std::map<ExtVar, Index> varmap_;
  IndexMap<std::string> external_type_name_;
  std::map<std::set<std::string>, std::string> union_name_;
  unordered::UnorderedMap<std::string, CType> ctypes_;
  const Container<StructuralType> *structural_types_ = nullptr;
  IndexMap<unordered::UnorderedSet<RoundedIdx>> rounded_types_;
  size_t next_name_counter_ = 0;

  /// Lazily-built index over `ctypes_` (see `named_ctypes`). Safe to cache: `ctypes_` is written
  /// only from `external_type_name_at`, which is private and reachable from the constructor and
  /// from itself alone — never after the construction walk finishes.
  mutable std::map<std::string, const CType *> named_ctypes_cache_;
};

/// Free-function factory mirroring upstream `PrintableCTypes::new`.
template <class ExtVar>
PrintableCTypes<ExtVar> make_printable_ctypes(const SerializableStructuralTypes<ExtVar> &stypes)
{
  return PrintableCTypes<ExtVar>(stypes);
}

} // namespace trex