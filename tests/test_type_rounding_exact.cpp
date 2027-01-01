// Unit tests for the exact weighted type rounding (research/type-rounding-algorithms.md §4.4b).
//
// The exact search is opt-in through `InferenceConfig::type_rounding_algorithm`; the default
// stays the ported upstream greedy, so these tests set the field explicitly and restore the
// global config afterwards.
//
// The capability model used here is deliberately independent of the implementation: the tests
// re-derive the capabilities from the public `StructuralType` fields and check the properties
// that matter — that the exact cover is sound (it provides everything the target needs), that it
// beats the greedy where the greedy is not minimal, that it never leaks a pointer into a
// non-pointer type, and that it falls back to the greedy on the inputs it cannot handle.

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdio>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <trex/c_types.hpp>
#include <trex/containers.hpp>
#include <trex/inference_config.hpp>
#include <trex/joinable_container.hpp>
#include <trex/structural.hpp>
#include <trex/type_rounding.hpp>

namespace {

using trex::BooleanOp;
using trex::Container;
using trex::FloatOp;
using trex::IntegerOp;
using trex::StructuralType;

/// Restores the global config when the test ends, so the tests do not leak into each other.
struct ConfigGuard
{
  trex::InferenceConfig saved;

  ConfigGuard() : saved(trex::config()) {}
  ~ConfigGuard() { trex::config() = saved; }
};

/// The names of the primitives `target` rounds to, sorted and comma-separated.
std::string joined(const std::vector<std::string> &names)
{
  std::string out;
  for (size_t i = 0; i < names.size(); ++i) {
    if (i > 0) {
      out += ",";
    }
    out += names[i];
  }
  return out;
}

/// The names of the primitives `target` rounds to, sorted.
std::vector<std::string> rounded_names(const std::vector<StructuralType> &prims,
                                       const std::vector<std::string> &names,
                                       const StructuralType &target)
{
  Container<StructuralType> stypes;
  trex::Index idx = stypes.insert(target);
  auto rounding = trex::round_up(stypes, prims, names);
  const auto *pair = rounding.get(stypes.get_canonical_index(idx));
  std::vector<std::string> out;
  if (pair != nullptr) {
    for (const auto &ri : pair->second.iter()) {
      out.push_back(ri.to_string());
    }
  }
  std::sort(out.begin(), out.end());
  return out;
}

/// The capabilities of a structural type, as sets.
struct CapSet
{
  bool pointer = false;
  bool code = false;
  bool zero_comparable = false;
  bool observed_boolean = false;
  std::set<size_t> upper_bound_sizes;
  std::set<size_t> copy_sizes;
  std::set<std::pair<IntegerOp, size_t>> integer_ops;
  std::set<std::pair<BooleanOp, size_t>> boolean_ops;
  std::set<std::pair<FloatOp, size_t>> float_ops;
};

/// The capabilities of `t`, derived from the public `StructuralType` fields only.
CapSet caps_of(const StructuralType &t)
{
  CapSet c;
  c.pointer = t.pointer_to.has_value();
  c.code = t.observed_code;
  c.zero_comparable = t.zero_comparable;
  c.observed_boolean = t.observed_boolean;
  if (t.upper_bound_size.has_value()) {
    c.upper_bound_sizes.insert(*t.upper_bound_size);
  }
  c.copy_sizes = t.copy_sizes;
  c.integer_ops = t.integer_ops;
  c.boolean_ops = t.boolean_ops;
  c.float_ops = t.float_ops;
  return c;
}

/// `true` iff `cover` provides every capability `target` needs.
bool covers(const CapSet &cover, const CapSet &target)
{
  if (target.pointer && !cover.pointer) {
    return false;
  }
  if (target.code && !cover.code) {
    return false;
  }
  if (target.zero_comparable && !cover.zero_comparable) {
    return false;
  }
  if (target.observed_boolean && !cover.observed_boolean) {
    return false;
  }
  if (!std::includes(cover.upper_bound_sizes.begin(), cover.upper_bound_sizes.end(),
                     target.upper_bound_sizes.begin(), target.upper_bound_sizes.end())) {
    return false;
  }
  if (!std::includes(cover.copy_sizes.begin(), cover.copy_sizes.end(),
                     target.copy_sizes.begin(), target.copy_sizes.end())) {
    return false;
  }
  if (!std::includes(cover.integer_ops.begin(), cover.integer_ops.end(),
                     target.integer_ops.begin(), target.integer_ops.end())) {
    return false;
  }
  if (!std::includes(cover.boolean_ops.begin(), cover.boolean_ops.end(),
                     target.boolean_ops.begin(), target.boolean_ops.end())) {
    return false;
  }
  if (!std::includes(cover.float_ops.begin(), cover.float_ops.end(),
                     target.float_ops.begin(), target.float_ops.end())) {
    return false;
  }
  return true;
}

/// The union of the capabilities of two structural types.
StructuralType merged(StructuralType a, const StructuralType &b)
{
  a.copy_sizes.insert(b.copy_sizes.begin(), b.copy_sizes.end());
  a.integer_ops.insert(b.integer_ops.begin(), b.integer_ops.end());
  a.boolean_ops.insert(b.boolean_ops.begin(), b.boolean_ops.end());
  a.float_ops.insert(b.float_ops.begin(), b.float_ops.end());
  a.zero_comparable = a.zero_comparable || b.zero_comparable;
  a.observed_boolean = a.observed_boolean || b.observed_boolean;
  a.observed_code = a.observed_code || b.observed_code;
  if (!a.upper_bound_size.has_value() && b.upper_bound_size.has_value()) {
    a.upper_bound_size = b.upper_bound_size;
  }
  return a;
}

/// The union of two capability sets.
void merge_caps(CapSet &dst, const CapSet &src)
{
  dst.pointer = dst.pointer || src.pointer;
  dst.code = dst.code || src.code;
  dst.zero_comparable = dst.zero_comparable || src.zero_comparable;
  dst.observed_boolean = dst.observed_boolean || src.observed_boolean;
  dst.upper_bound_sizes.insert(src.upper_bound_sizes.begin(), src.upper_bound_sizes.end());
  dst.copy_sizes.insert(src.copy_sizes.begin(), src.copy_sizes.end());
  dst.integer_ops.insert(src.integer_ops.begin(), src.integer_ops.end());
  dst.boolean_ops.insert(src.boolean_ops.begin(), src.boolean_ops.end());
  dst.float_ops.insert(src.float_ops.begin(), src.float_ops.end());
}

/// The standard C primitive set.
std::pair<std::vector<std::string>, std::vector<StructuralType>> c_primitives()
{
  return trex::c_types::structural_types_for_all_primitive_c_types();
}

/// The primitive called `name`, or nullptr.
const StructuralType *prim_by_name(const std::vector<StructuralType> &prims,
                                   const std::vector<std::string> &names,
                                   const std::string &name)
{
  for (size_t i = 0; i < names.size(); ++i) {
    if (names[i] == name) {
      return &prims[i];
    }
  }
  return nullptr;
}

/// The capabilities the named primitives provide together — i.e. what the cover provides.
CapSet cover_caps(const std::vector<StructuralType> &prims,
                  const std::vector<std::string> &prim_names,
                  const std::vector<std::string> &selected)
{
  CapSet out;
  for (const std::string &n : selected) {
    for (size_t i = 0; i < prim_names.size(); ++i) {
      if (prim_names[i] == n) {
        merge_caps(out, caps_of(prims[i]));
        break;
      }
    }
  }
  return out;
}

/// The observable outcome of rounding `target`: the names of the selected primitives, or the
/// failure the rounding ended with.
std::string rounding_outcome(const std::vector<StructuralType> &prims,
                              const std::vector<std::string> &names,
                              const StructuralType &target)
{
  try {
    return joined(rounded_names(prims, names, target));
  } catch (const std::exception &e) {
    return std::string("failed: ") + e.what();
  }
}

/// `true` iff `name` does not occur in `names`.
bool has_name(const std::vector<std::string> &names, const std::string &name)
{
  return std::find(names.begin(), names.end(), name) != names.end();
}

} // namespace

// ---------------------------------------------------------------------------
// The exact search must be able to round every primitive to itself.
// ---------------------------------------------------------------------------

TEST(TypeRoundingExact, exact_rounds_every_primitive_to_itself)
{
  ConfigGuard guard;
  trex::config().type_rounding_algorithm =
      trex::TypeRoundingAlgorithm::ExactWeightedPrecision;

  auto [names, prims] = c_primitives();
  ASSERT_EQ(names.size(), size_t(25));

  for (size_t i = 0; i < names.size(); ++i) {
    std::vector<std::string> want = {names[i]};
    ASSERT_EQ(joined(rounded_names(prims, names, prims[i])), joined(want));
  }
}

// ---------------------------------------------------------------------------
// The greedy is an elimination greedy, not a minimum cover: on this instance it
// keeps three primitives where two suffice.
// ---------------------------------------------------------------------------

TEST(TypeRoundingExact, exact_beats_greedy_on_a_constructed_instance)
{
  ConfigGuard guard;

  StructuralType small_a;
  small_a.integer_ops.insert({IntegerOp::Add, 4});
  StructuralType small_b;
  small_b.integer_ops.insert({IntegerOp::Sub, 4});
  StructuralType small_c;
  small_c.integer_ops.insert({IntegerOp::Mult, 4});
  StructuralType big = small_a;
  big.integer_ops.insert({IntegerOp::Sub, 4});

  std::vector<StructuralType> prims = {small_a, small_b, small_c, big};
  std::vector<std::string> names = {"small_a", "small_b", "small_c", "big"};

  StructuralType target;
  target.integer_ops.insert({IntegerOp::Add, 4});
  target.integer_ops.insert({IntegerOp::Sub, 4});
  target.integer_ops.insert({IntegerOp::Mult, 4});

  trex::config().type_rounding_algorithm = trex::TypeRoundingAlgorithm::UpstreamGreedy;
  std::vector<std::string> greedy = rounded_names(prims, names, target);

  trex::config().type_rounding_algorithm = trex::TypeRoundingAlgorithm::ExactWeightedPrecision;
  std::vector<std::string> exact = rounded_names(prims, names, target);

  ASSERT_EQ(joined(greedy), "small_a,small_b,small_c");
  ASSERT_EQ(joined(exact), "big,small_c");
  ASSERT_TRUE(exact.size() < greedy.size());
  ASSERT_TRUE(covers(cover_caps(prims, names, exact), caps_of(target)));
}

// ---------------------------------------------------------------------------
// Whatever the exact search returns must cover the target.
// ---------------------------------------------------------------------------

TEST(TypeRoundingExact, exact_cover_is_sound_on_real_primitives)
{
  ConfigGuard guard;
  trex::config().type_rounding_algorithm =
      trex::TypeRoundingAlgorithm::ExactWeightedPrecision;

  auto [names, prims] = c_primitives();

  // Every primitive rounds to itself, so it covers itself.
  for (size_t i = 0; i < names.size(); ++i) {
    std::vector<std::string> got = rounded_names(prims, names, prims[i]);
    ASSERT_TRUE(covers(cover_caps(prims, names, got), caps_of(prims[i])));
  }

  // A signed/unsigned pair needs both halves.
  const StructuralType *int_t = prim_by_name(prims, names, "Int");
  const StructuralType *uint_t = prim_by_name(prims, names, "Uint");
  const StructuralType *float_t = prim_by_name(prims, names, "Float");
  ASSERT_TRUE(int_t != nullptr && uint_t != nullptr && float_t != nullptr);

  StructuralType int_uint = merged(*int_t, *uint_t);
  std::vector<std::string> got = rounded_names(prims, names, int_uint);
  ASSERT_TRUE(covers(cover_caps(prims, names, got), caps_of(int_uint)));

  StructuralType int_uint_float = merged(int_uint, *float_t);
  got = rounded_names(prims, names, int_uint_float);
  ASSERT_TRUE(covers(cover_caps(prims, names, got), caps_of(int_uint_float)));

  // A bare copy size.
  StructuralType copy8;
  copy8.copy_sizes.insert(8);
  got = rounded_names(prims, names, copy8);
  ASSERT_TRUE(covers(cover_caps(prims, names, got), caps_of(copy8)));
}

// ---------------------------------------------------------------------------
// The search must not leak a pointer into a type that has none: the exact cover
// is applied to the type, and `apply_to_structural_type` rejects that.
// ---------------------------------------------------------------------------

TEST(TypeRoundingExact, exact_does_not_emit_a_pointer_for_a_non_pointer_target)
{
  ConfigGuard guard;
  trex::config().type_rounding_algorithm =
      trex::TypeRoundingAlgorithm::ExactWeightedPrecision;

  auto [names, prims] = c_primitives();

  StructuralType target;
  target.copy_sizes.insert(8);
  target.upper_bound_size = 8;
  target.integer_ops.insert({IntegerOp::Add, 8});
  target.integer_ops.insert({IntegerOp::Sub, 8});
  target.integer_ops.insert({IntegerOp::And, 8});
  target.integer_ops.insert({IntegerOp::Eq, 8});

  std::vector<std::string> got = rounded_names(prims, names, target);
  ASSERT_TRUE(!has_name(got, "VoidPtr"));
  ASSERT_TRUE(!cover_caps(prims, names, got).pointer);

  // With uniform weights the exact cover prefers the pointer primitive, so this
  // exercises the fallback: the greedy never emits a pointer for a non-pointer
  // type, and no invariant error may escape.
  trex::TypeRoundingWeights unit;
  unit.is_pointer = 1;
  unit.is_code = 1;
  unit.float_op = 1;
  unit.weak_flag = 1;
  unit.unsigned_integer_op = 1;
  unit.default_weight = 1;
  trex::config().type_rounding_weights = unit;

  got = rounded_names(prims, names, target);
  ASSERT_TRUE(!has_name(got, "VoidPtr"));
  ASSERT_TRUE(!cover_caps(prims, names, got).pointer);
}

// ---------------------------------------------------------------------------
// Sizes no primitive supports become padding, not a failed rounding.
// ---------------------------------------------------------------------------

TEST(TypeRoundingExact, exact_uses_padding_for_an_unsupported_copy_size)
{
  ConfigGuard guard;
  trex::config().type_rounding_algorithm =
      trex::TypeRoundingAlgorithm::ExactWeightedPrecision;

  auto [names, prims] = c_primitives();

  StructuralType target;
  target.copy_sizes.insert(3);

  std::vector<std::string> want = {"padding[3]"};
  ASSERT_EQ(joined(rounded_names(prims, names, target)), joined(want));
}

// ---------------------------------------------------------------------------
// A capability no primitive provides is outside the search's model, so the
// exact mode must hand the type back to the greedy and produce exactly what
// the greedy produces.
// ---------------------------------------------------------------------------

TEST(TypeRoundingExact, exact_falls_back_for_an_unsupported_capability)
{
  ConfigGuard guard;

  auto [names, prims] = c_primitives();

  StructuralType target;
  target.integer_ops.insert({IntegerOp::Add, 3});

  trex::config().type_rounding_algorithm = trex::TypeRoundingAlgorithm::UpstreamGreedy;
  std::string greedy = rounding_outcome(prims, names, target);

  trex::config().type_rounding_algorithm = trex::TypeRoundingAlgorithm::ExactWeightedPrecision;
  std::string exact = rounding_outcome(prims, names, target);

  ASSERT_EQ(exact, greedy);
}

// ---------------------------------------------------------------------------
// The search must be deterministic: the same target must round to the same
// primitives every time.
// ---------------------------------------------------------------------------

TEST(TypeRoundingExact, exact_is_deterministic)
{
  ConfigGuard guard;
  trex::config().type_rounding_algorithm =
      trex::TypeRoundingAlgorithm::ExactWeightedPrecision;

  auto [names, prims] = c_primitives();
  const StructuralType *int_t = prim_by_name(prims, names, "Int");
  const StructuralType *float_t = prim_by_name(prims, names, "Float");
  ASSERT_TRUE(int_t != nullptr && float_t != nullptr);
  StructuralType target = merged(*int_t, *float_t);

  std::vector<std::string> first = rounded_names(prims, names, target);
  std::vector<std::string> second = rounded_names(prims, names, target);
  ASSERT_EQ(joined(first), joined(second));
  ASSERT_TRUE(!first.empty());
}

// ---------------------------------------------------------------------------
// The pipeline's post-rewrites must run on the exact output: a 1-byte type is
// rounded to `Undefined1` and then rewritten to `Char`.
// ---------------------------------------------------------------------------

TEST(TypeRoundingExact, exact_pipeline_rewrites_undefined_to_char)
{
  ConfigGuard guard;
  trex::config().type_rounding_algorithm =
      trex::TypeRoundingAlgorithm::ExactWeightedPrecision;

  Container<StructuralType> stypes;
  StructuralType target;
  target.copy_sizes.insert(1);
  trex::Index idx = stypes.insert(target);

  trex::round_up_to_c_types(stypes);

  auto [names, prims] = c_primitives();
  const StructuralType *char_t = prim_by_name(prims, names, "Char");
  ASSERT_TRUE(char_t != nullptr);
  ASSERT_TRUE(stypes.get(idx) == *char_t);
}

// ---------------------------------------------------------------------------
// A pointer that is also read at a smaller width. This is the shape that makes
// `PrintableCTypes` emit a union `{ int32_t alt_0; T * alt_1; }` instead of the plain `T *`,
// so it is also the shape where the pointee must survive `round_up_to_c_types`.
// ---------------------------------------------------------------------------

namespace {

/// An aggregate that rounds to a single `Undefined8`: no capability of its own, just a width and
/// a copy size. This is the shape the `undefined-N`->integer rewrite replaces.
struct FlattenedAggregate
{
  Container<StructuralType> stypes;
  trex::Index agg;

  FlattenedAggregate()
  {
    StructuralType t;
    t.upper_bound_size = 8;
    t.copy_sizes.insert(8);
    t.colocated_struct_fields.emplace(8, trex::Index(1));
    agg = stypes.insert(t);
  }
};

} // namespace

// ---------------------------------------------------------------------------
// The `undefined-N`->integer rewrite substitutes a bare primitive's structural type, which
// carries no `colocated_struct_fields`. An aggregate whose capabilities that one primitive
// happens to satisfy would otherwise be flattened to a scalar and lose every field with it.
// ---------------------------------------------------------------------------

TEST(TypeRoundingExact, undefined_rewrite_keeps_a_flattened_aggregates_fields)
{
  FlattenedAggregate c;
  trex::round_up_to_c_types(c.stypes);
  ASSERT_TRUE(c.stypes.get(c.agg).colocated_struct_fields.size() == 1);
}

TEST(TypeRoundingExact, undefined_rewrite_off_keeps_a_flattened_aggregates_fields)
{
  ConfigGuard guard;
  trex::config().round_up_undefined_n_to_integer = false;

  FlattenedAggregate c;
  trex::round_up_to_c_types(c.stypes);
  ASSERT_TRUE(c.stypes.get(c.agg).colocated_struct_fields.size() == 1);
}

// ---------------------------------------------------------------------------
// A pointer read at a narrower width rounds to two primitives, so `PrintableCTypes` prints a
// union `{ int32_t alt_0; T * alt_1; }` instead of the plain `T *`. The pointee must survive the
// rounding, or `alt_1` points at a struct with its members stripped.
// ---------------------------------------------------------------------------

TEST(TypeRoundingExact, pointer_with_a_narrow_copy_keeps_its_pointee)
{
  Container<StructuralType> stypes;
  StructuralType pointee;
  pointee.upper_bound_size = 8;
  pointee.copy_sizes.insert(8);
  pointee.colocated_struct_fields.emplace(8, trex::Index(1));
  trex::Index pointee_idx = stypes.insert(pointee);

  StructuralType ptr;
  ptr.upper_bound_size = 8;
  ptr.copy_sizes.insert(8);
  ptr.copy_sizes.insert(4); // the extra width that forces a union
  ptr.zero_comparable = true;
  ptr.pointer_to = pointee_idx;
  ptr.integer_ops.insert({IntegerOp::Add, 8});
  trex::Index ptr_idx = stypes.insert(ptr);

  // The union is what the printer will emit, so it must really be two primitives.
  const std::string rounded =
      rounding_outcome(c_primitives().second, c_primitives().first, stypes.get(ptr_idx));
  ASSERT_TRUE(rounded.find("VoidPtr") != std::string::npos);
  ASSERT_TRUE(rounded.find(',') != std::string::npos);

  trex::round_up_to_c_types(stypes);

  ASSERT_TRUE(stypes.get(ptr_idx).pointer_to.has_value());
  ASSERT_TRUE(stypes.get(pointee_idx).colocated_struct_fields.size() == 1);
}
