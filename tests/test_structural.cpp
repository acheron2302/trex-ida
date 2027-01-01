// Unit tests for the structural type engine (structural.cpp).

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <trex/containers.hpp>
#include <trex/error.hpp>
#include <trex/il.hpp>
#include <trex/inference_config.hpp>
#include <trex/joinable_container.hpp>
#include <trex/ssa.hpp>
#include <trex/structural.hpp>

namespace {

using trex::AggregateSize;
using trex::Container;
using trex::Index;
using trex::IntegerOp;
using trex::StructuralType;
using trex::Variable;

struct ConfigGuard
{
  trex::InferenceConfig saved;
  ConfigGuard() : saved(trex::config()) {}
  ~ConfigGuard() { trex::config() = saved; }
};

std::shared_ptr<const trex::ssa::SSA> simple_ssa()
{
  trex::Program prog =
      trex::Program::create({ trex::AddressSpace{ "ram", trex::Endian::Little, 8 } });
  prog.begin_function("f", {}, 0x1000);
  prog.add_one_machine_instruction({
    trex::Instruction{ 0x1000, trex::Op(trex::OpKind::Nop), Variable::unused(),
                       { Variable::unused(), Variable::unused() }, {} },
  });
  prog.end_function();
  auto program = std::make_shared<trex::Program>(std::move(prog));
  return std::make_shared<const trex::ssa::SSA>(trex::ssa::SSA::compute_from(program));
}

trex::ssa::Variable ssa_var(std::size_t idx)
{
  return trex::ssa::Variable::variable(trex::ssa::SSAVariable(idx));
}

} // namespace

TEST(Structural, EnumAndAggregateHelpersCoverAllVariants)
{
  for ( IntegerOp op : trex::all_integer_ops() )
  {
    EXPECT_FALSE(trex::to_string(op).empty());
    EXPECT_FALSE(trex::to_string(op).empty());
  }
  // Exercise the few enum values not in `all_integer_ops()` and the invalid fallbacks.
  for ( int i = 0; i <= 255; ++i )
  {
    EXPECT_FALSE(trex::to_string(static_cast<IntegerOp>(i)).empty());
    EXPECT_FALSE(trex::to_string(static_cast<trex::BooleanOp>(i)).empty());
    EXPECT_FALSE(trex::to_string(static_cast<trex::FloatOp>(i)).empty());
    EXPECT_FALSE(trex::to_string(static_cast<trex::Padding>(i)).empty());
  }
  EXPECT_EQ(trex::to_string(static_cast<IntegerOp>(255)), "?");
  EXPECT_EQ(trex::to_string(static_cast<trex::BooleanOp>(255)), "?");
  EXPECT_EQ(trex::to_string(static_cast<trex::FloatOp>(255)), "?");
  EXPECT_EQ(trex::to_string(static_cast<trex::Padding>(255)), "?");

  const AggregateSize def = AggregateSize::definite(4);
  const AggregateSize indef_struct = AggregateSize::indefinite_struct_lower_bounded_by(2);
  const AggregateSize indef_array = AggregateSize::indefinite_array_with_element_size(1);
  const AggregateSize oof = AggregateSize::indefinite_out_of_fuel();

  EXPECT_EQ(*def.cmp_with_indefinite_as_infinity(AggregateSize::definite(4)), 0);
  EXPECT_LT(*def.cmp_with_indefinite_as_infinity(AggregateSize::definite(8)), 0);
  EXPECT_GT(*def.cmp_with_indefinite_as_infinity(AggregateSize::definite(2)), 0);
  EXPECT_LT(*def.cmp_with_indefinite_as_infinity(indef_struct), 0);
  EXPECT_GT(*indef_array.cmp_with_indefinite_as_infinity(def), 0);
  EXPECT_EQ(*indef_struct.cmp_with_indefinite_as_infinity(indef_array), 0);
  EXPECT_EQ(def.cmp_with_indefinite_as_infinity(oof), std::nullopt);
  EXPECT_EQ(oof.cmp_with_indefinite_as_infinity(def), std::nullopt);

  EXPECT_EQ(def.debug_string(), "Definite(4)");
  EXPECT_EQ(indef_struct.debug_string(), "IndefiniteStructLowerBoundedBy(2)");
  EXPECT_EQ(indef_array.debug_string(), "IndefiniteArrayWithElementSize(1)");
  EXPECT_EQ(oof.debug_string(), "IndefiniteOutOfFuel");
}

TEST(Structural, ObservedSizeAggregateSizeAndDebugString)
{
  StructuralType empty;
  EXPECT_EQ(empty.observed_size(), std::nullopt);
  EXPECT_EQ(empty.aggregate_size(Container<StructuralType>{}, std::nullopt), std::nullopt);

  StructuralType bounded;
  bounded.upper_bound_size = 8;
  bounded.copy_sizes.insert(1);
  bounded.copy_sizes.insert(16);
  bounded.zero_comparable = true;
  bounded.pointer_to = Index{ 0, 3 };
  bounded.observed_boolean = true;
  bounded.integer_ops.insert({ IntegerOp::Add, 8 });
  bounded.boolean_ops.insert({ trex::BooleanOp::And, 8 });
  bounded.float_ops.insert({ trex::FloatOp::Add, 8 });
  bounded.observed_code = true;
  bounded.colocated_struct_fields[4] = Index{ 0, 7 };
  bounded.observed_array = true;
  EXPECT_EQ(bounded.observed_size(), 8);
  EXPECT_TRUE(bounded.set_upper_bound_size(8));
  EXPECT_FALSE(bounded.set_upper_bound_size(16));

  const std::string dbg = bounded.debug_string();
  EXPECT_NE(dbg.find("upper_bound_size=8"), std::string::npos);
  EXPECT_NE(dbg.find("copy_sizes={1,16}"), std::string::npos);
  EXPECT_NE(dbg.find("zero_comparable=true"), std::string::npos);
  EXPECT_NE(dbg.find("pointer_to=3"), std::string::npos);
  EXPECT_NE(dbg.find("observed_boolean=true"), std::string::npos);
  EXPECT_NE(dbg.find("integer_ops={"), std::string::npos);
  EXPECT_NE(dbg.find("boolean_ops={"), std::string::npos);
  EXPECT_NE(dbg.find("float_ops={"), std::string::npos);
  EXPECT_NE(dbg.find("observed_code=true"), std::string::npos);
  EXPECT_NE(dbg.find("colocated_struct_fields={4:7}"), std::string::npos);
  EXPECT_NE(dbg.find("observed_array=true"), std::string::npos);

  StructuralType ilconst;
  ilconst.is_type_for_il_constant_variable = true;
  EXPECT_EQ(ilconst.debug_string(), "StructuralTypeForILConstantVariable");
  EXPECT_TRUE(ilconst.refers_to().empty());
  EXPECT_TRUE(ilconst.refers_to_mut().empty());
  ilconst.pointer_to = Index{ 0, 1 };
  ilconst.colocated_struct_fields[0] = Index{ 0, 2 };

  bounded.colocated_struct_fields.clear();
  Container<StructuralType> c;
  const Index child = c.insert(bounded);
  const Index struct_idx = c.insert(StructuralType{});
  c.get_mut(struct_idx).upper_bound_size = 4;
  c.get_mut(struct_idx).colocated_struct_fields[0] = child;
  c.get_mut(struct_idx).colocated_struct_fields[8] = child;
  EXPECT_EQ(c.get(struct_idx).aggregate_size(c, (size_t)0)->kind,
            AggregateSize::Kind::IndefiniteOutOfFuel);
  const auto agg = c.get(struct_idx).aggregate_size(c, std::nullopt);
  ASSERT_TRUE(agg.has_value());
  EXPECT_EQ(agg->kind, AggregateSize::Kind::IndefiniteStructLowerBoundedBy);

  // Array of structs warning path.
  c.get_mut(struct_idx).observed_array = true;
  EXPECT_TRUE(c.get(struct_idx).aggregate_size(c, std::nullopt).has_value());

  // Flexible array field and field with unknown size.
  const Index flex = c.insert(c.get(child));
  c.get_mut(flex).colocated_struct_fields.clear();
  c.get_mut(flex).observed_array = true;
  c.get_mut(flex).upper_bound_size = 4;
  const Index empty_child = c.insert(StructuralType{});
  const Index struct2 = c.insert(StructuralType{});
  c.get_mut(struct2).upper_bound_size = 2;
  c.get_mut(struct2).colocated_struct_fields[0] = empty_child;
  c.get_mut(struct2).colocated_struct_fields[4] = flex;
  const auto agg2 = c.get(struct2).aggregate_size(c, std::nullopt);
  ASSERT_TRUE(agg2.has_value());
  EXPECT_EQ(agg2->kind, AggregateSize::Kind::IndefiniteStructLowerBoundedBy);

  // A type that only has an unsized array.
  StructuralType arr;
  arr.observed_array = true;
  arr.upper_bound_size = 4;
  EXPECT_EQ(*arr.aggregate_size(Container<StructuralType>{}, std::nullopt),
            AggregateSize::indefinite_array_with_element_size(4));
}

TEST(Structural, JoinMergesFieldsAndCoversConfigBranches)
{
  ConfigGuard guard;
  trex::config().join_colocated_struct_fields_by_offset = true;
  Container<StructuralType> c;
  trex::DelayedJoiner joiner = trex::DelayedJoiner::new_for(c);

  StructuralType left;
  left.upper_bound_size = 4;
  left.zero_comparable = true;
  left.copy_sizes.insert(2);
  left.integer_ops.insert({ IntegerOp::Add, 4 });
  left.observed_array = true;
  left.array_element_count = 2;
  left.pointer_to = c.insert(StructuralType{});
  left.colocated_struct_fields[0] = c.insert(StructuralType{});
  left.colocated_struct_fields[8] = c.insert(StructuralType{});

  StructuralType right;
  right.upper_bound_size = 8;
  right.observed_boolean = true;
  right.boolean_ops.insert({ trex::BooleanOp::Or, 1 });
  right.float_ops.insert({ trex::FloatOp::Add, 4 });
  right.observed_code = true;
  right.array_element_count = 5;
  right.pointer_to = c.insert(StructuralType{});
  right.colocated_struct_fields[0] = c.insert(StructuralType{});
  right.colocated_struct_fields[12] = c.insert(StructuralType{});

  // Default offset-preserving merge joins matching fields and keeps disjoint ones.
  {
    StructuralType a = left;
    StructuralType b = right;
    const Index old_ptr = *a.pointer_to;
    const Index other_ptr = *b.pointer_to;
    EXPECT_EQ(a.join(std::move(b), joiner), std::nullopt);
    EXPECT_EQ(*a.upper_bound_size, 4);
    EXPECT_TRUE(a.zero_comparable);
    EXPECT_TRUE(a.observed_boolean);
    EXPECT_TRUE(a.observed_code);
    EXPECT_TRUE(a.observed_array);
    EXPECT_EQ(*a.array_element_count, 5);
    EXPECT_TRUE(a.colocated_struct_fields.count(12));
    EXPECT_TRUE(*a.pointer_to == old_ptr);
    // Direct schedules were queued for both the pointer pair and the matching struct field.
    const auto first_pair = joiner.pop_index_pair();
    const auto second_pair = joiner.pop_index_pair();
    ASSERT_TRUE(first_pair.has_value());
    ASSERT_TRUE(second_pair.has_value());
    EXPECT_TRUE((*first_pair == std::make_pair(old_ptr, other_ptr))
                || (*second_pair == std::make_pair(old_ptr, other_ptr)));
  }
  trex::config().join_colocated_struct_fields_by_offset = false;

  // Forced clone-and-join and max upper bound.
  {
    trex::DelayedJoiner j2 = trex::DelayedJoiner::new_for(c);
    StructuralType a = left;
    StructuralType b = right;
    const Index old_ptr = *a.pointer_to;
    trex::with_FORCE_CLONE_AND_JOIN_INSTEAD_OF_DIRECT_SCHEDULE_set([&] {
      trex::with_FORCE_UPPER_BOUND_TO_BE_MAX_INSTEAD_OF_MIN_WHEN_JOINING_set([&] {
        EXPECT_EQ(a.join(std::move(b), j2), std::nullopt);
      });
    });
    EXPECT_EQ(*a.upper_bound_size, 8);
    EXPECT_FALSE(*a.pointer_to == old_ptr);
    ASSERT_TRUE(j2.pop_clone_and_join().has_value());
  }

  // Upstream positional merge path, both matching and mismatching layouts.
  trex::config().join_colocated_struct_fields_by_offset = false;
  trex::config().direct_join_struct_fields_rather_than_clone_and_join = true;
  {
    trex::DelayedJoiner j3 = trex::DelayedJoiner::new_for(c);
    StructuralType a;
    a.colocated_struct_fields[4] = c.insert(StructuralType{});
    a.colocated_struct_fields[8] = c.insert(StructuralType{});
    StructuralType b;
    b.colocated_struct_fields[4] = c.insert(StructuralType{});
    EXPECT_EQ(a.join(std::move(b), j3), std::nullopt);
    EXPECT_EQ(a.colocated_struct_fields.size(), (size_t)2);
    EXPECT_TRUE(j3.pop_index_pair().has_value());
  }
  {
    trex::DelayedJoiner j4 = trex::DelayedJoiner::new_for(c);
    StructuralType a;
    a.colocated_struct_fields[4] = c.insert(StructuralType{});
    StructuralType b;
    b.colocated_struct_fields[8] = c.insert(StructuralType{});
    EXPECT_EQ(a.join(std::move(b), j4), std::nullopt);
    EXPECT_TRUE(a.colocated_struct_fields.empty());
  }
  {
    trex::DelayedJoiner j5 = trex::DelayedJoiner::new_for(c);
    trex::with_FORCE_CLONE_AND_JOIN_INSTEAD_OF_DIRECT_SCHEDULE_set([&] {
      StructuralType a;
      a.colocated_struct_fields[4] = c.insert(StructuralType{});
      StructuralType b;
      b.colocated_struct_fields[4] = c.insert(StructuralType{});
      EXPECT_EQ(a.join(std::move(b), j5), std::nullopt);
    });
    EXPECT_TRUE(j5.pop_clone_and_join().has_value());
  }

  // Constant-variable type joins are ignored.
  StructuralType ilc;
  ilc.is_type_for_il_constant_variable = true;
  StructuralType plain;
  plain.upper_bound_size = 16;
  const auto joined_ilc = plain.join(ilc, joiner);
  ASSERT_TRUE(joined_ilc.has_value());
  EXPECT_EQ(*plain.upper_bound_size, 16);
  const auto joined_plain = ilc.join(plain, joiner);
  ASSERT_TRUE(joined_plain.has_value());
  EXPECT_EQ(joined_plain->upper_bound_size, std::optional<size_t>(16));

  // Empty struct-field maps and equality of pointer fields.
  StructuralType eq_a;
  StructuralType eq_b;
  eq_a.upper_bound_size = 4;
  eq_b.upper_bound_size = 8;
  EXPECT_FALSE(eq_a == eq_b);
  eq_a.upper_bound_size = 8;
  eq_a.pointer_to = Index{ 0, 1 };
  eq_b.pointer_to = Index{ 0, 1 };
  EXPECT_TRUE(eq_a == eq_b);
}

TEST(Structural, CapabilitiesQueriesConversionsAndDump)
{
  ConfigGuard guard;
  trex::config().allow_aggregate_analysis_to_set_upper_bound_size = true;
  auto ssa = simple_ssa();
  trex::StructuralTypes st(ssa);

  const trex::ssa::Variable a = ssa_var(1);
  const trex::ssa::Variable b = ssa_var(2);
  const trex::ssa::Variable d = ssa_var(3);
  const trex::ssa::Variable e = ssa_var(4);
  const trex::ssa::Variable f = ssa_var(5);

  st.capability_deref(a, 8, b, 4);
  st.capability_compared_against_zero(a, 8);
  st.capability_phi_node(b, d);
  st.capability_copied_from(d, a, 8);
  st.capability_copied_from(e, f, 4);
  st.capability_gvn_congruent({});
  st.capability_gvn_congruent({ a, b });
  st.capability_known_boolean(b);
  st.capability_boolean_op(b, trex::BooleanOp::And, 1);
  st.capability_integer_op(b, IntegerOp::Add, 8);
  st.capability_float_op(b, trex::FloatOp::Add, 8);
  st.capability_pointer_to_code(a);
  st.capability_have_same_type(d, e);

  ASSERT_TRUE(st.get_type_index(a).has_value());
  EXPECT_FALSE(st.get_type_index(ssa_var(999)).has_value());
  EXPECT_EQ(st.get_type_of(ssa_var(999)), nullptr);
  const StructuralType *ta = st.get_type_of(a);
  ASSERT_NE(ta, nullptr);
  EXPECT_TRUE(ta->pointer_to.has_value());
  EXPECT_EQ(ta->observed_size(), 8);
  EXPECT_TRUE(st.get_type_from_index(*st.get_type_index(a)) != nullptr);

  // Deep clone and canonicalization.
  trex::StructuralTypes cloned = st.deep_clone();
  ASSERT_TRUE(cloned.get_type_index(a).has_value());
  EXPECT_TRUE(cloned.are_equal_at_indexes(*cloned.get_type_index(a),
                                          *cloned.get_type_index(b)));
  st.canonicalize_indexes();
  EXPECT_TRUE(st.are_equal_at_indexes(*st.get_type_index(a), *st.get_type_index(b)));
  EXPECT_NE(st.debug_string().find("StructuralTypes {"), std::string::npos);

  // Conversions.
  const Index idx = st.types.insert(StructuralType{});
  st.convert_to_struct(idx, { { 1, trex::Padding::IsValue },
                              { 4, trex::Padding::IsValue },
                              { 8, trex::Padding::IsPadding } },
                       true);
  ASSERT_TRUE(st.types.get(idx).colocated_struct_fields.count(1));
  ASSERT_TRUE(st.types.get(idx).colocated_struct_fields.count(13));
  EXPECT_FALSE(st.types.get(idx).colocated_struct_fields.empty());
  const Index unsized = st.types.get(idx).colocated_struct_fields.rbegin()->second;
  EXPECT_TRUE(st.types.get(unsized).observed_array);
  // Convert again to exercise the existing-struct diagnostics, both matching and
  // mismatching unsized-array positions.
  st.convert_to_struct(idx, { { 4, trex::Padding::IsValue },
                              { 4, trex::Padding::IsValue } },
                       true);
  st.convert_to_struct(idx, { { 2, trex::Padding::IsPadding },
                              { 6, trex::Padding::IsValue } },
                       true);
  st.convert_to_struct(idx, { { 4, trex::Padding::IsValue } }, false);

  const Index arr_idx = st.types.insert(StructuralType{});
  st.convert_to_array(arr_idx, 4);
  EXPECT_TRUE(st.types.get(arr_idx).observed_array);
  st.convert_to_array(arr_idx, 8);
  st.mark_types_as_equal(idx, arr_idx);

  // Query/dump paths over a richer map.
  st.type_map.emplace(trex::ssa::Variable::constant_value(trex::ProgPoint::insn(0), 0, 7), arr_idx);
  st.type_map.emplace(ssa_var(42), idx);
  st.type_map.emplace(trex::ssa::Variable::value_irrelevant_constant(), idx);
  const std::string dot = trex::generate_dot(st, std::nullopt);
  EXPECT_NE(dot.find("digraph StructuralTypes {"), std::string::npos);
  const std::string dot_highlight = trex::generate_dot(st, 0);
  EXPECT_NE(dot_highlight.find("c7"), std::string::npos);

  const std::string path = "test_structural_types.dot";
  trex::write_dot(st, path, std::nullopt);
  std::ifstream in(path);
  ASSERT_TRUE(in.good());
  std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  EXPECT_NE(content.find("digraph StructuralTypes"), std::string::npos);
  in.close();
  std::remove(path.c_str());
}

TEST(Structural, PropagatesPointernessThroughArithmetic)
{
  trex::Program prog =
      trex::Program::create({ trex::AddressSpace{ "ram", trex::Endian::Little, 8 } });
  prog.begin_function("f", {}, 0x1000);
  auto add_ins = [&](uint64_t addr, trex::OpKind kind, std::size_t out_off,
                     Variable in0, Variable in1) {
    prog.add_one_machine_instruction({
      trex::Instruction{ addr, trex::Op(kind), Variable::varnode(0, out_off, 8),
                         { in0, in1 }, {} },
    });
  };
  add_ins(0x1000, trex::OpKind::IntAdd, 0, Variable::constant(4, 8),
          Variable::varnode(0, 8, 8));
  add_ins(0x1010, trex::OpKind::IntSub, 16, Variable::varnode(0, 24, 8),
          Variable::constant(4, 8));
  add_ins(0x1020, trex::OpKind::IntAdd, 32, Variable::constant(1, 8),
          Variable::constant(2, 8));
  add_ins(0x1030, trex::OpKind::IntAdd, 48, Variable::varnode(0, 56, 8),
          Variable::varnode(0, 64, 8));
  add_ins(0x1040, trex::OpKind::IntAdd, 72, Variable::constant(4, 8),
          Variable::varnode(0, 80, 8));
  add_ins(0x1050, trex::OpKind::IntAdd, 96, Variable::constant(4, 8),
          Variable::varnode(0, 104, 8));
  prog.add_one_machine_instruction({
    trex::Instruction{ 0x1060, trex::Op(trex::OpKind::Nop), Variable::unused(),
                       { Variable::unused(), Variable::unused() }, {} },
  });
  prog.end_function();
  auto program = std::make_shared<trex::Program>(std::move(prog));
  auto ssa = std::make_shared<const trex::ssa::SSA>(trex::ssa::SSA::compute_from(program));
  trex::StructuralTypes st(ssa);

  auto inputvar = [&](std::size_t pc, std::size_t idx) { return ssa->get_input_variable(pc, idx); };
  auto outputvar = [&](std::size_t pc) { return ssa->get_output_variable(pc); };

  // pc1: base is a pointer, result is not -> result becomes a pointer.
  const trex::ssa::Variable base1 = inputvar(1, 1);
  st.capability_integer_op(base1, IntegerOp::Add, 8);
  const Index base1_idx = *st.get_type_index(base1);
  st.types.get_mut(base1_idx).pointer_to = st.types.insert_default();
  st.capability_integer_op(outputvar(1), IntegerOp::Add, 8);

  // pc2: result is a pointer, base has no type yet -> base gets a pointer.
  const trex::ssa::Variable res2 = outputvar(2);
  st.capability_integer_op(res2, IntegerOp::Sub, 8);
  const Index res2_idx = *st.get_type_index(res2);
  st.types.get_mut(res2_idx).pointer_to = st.types.insert_default();
  const trex::ssa::Variable base2 = inputvar(2, 0);
  st.capability_integer_op(base2, IntegerOp::Sub, 8);

  // pc5: result is a pointer, base exists without pointer -> base gets one.
  const trex::ssa::Variable base5 = inputvar(5, 1);
  st.capability_integer_op(base5, IntegerOp::Add, 8);
  const trex::ssa::Variable res5 = outputvar(5);
  st.capability_integer_op(res5, IntegerOp::Add, 8);
  const Index res5_idx = *st.get_type_index(res5);
  st.types.get_mut(res5_idx).pointer_to = st.types.insert_default();

  // pc6: base variable has no type entry -> skipped.
  st.propagate_pointerness_through_arithmetic_constraints();

  EXPECT_TRUE(st.get_type_of(outputvar(1))->pointer_to.has_value());
  EXPECT_TRUE(st.get_type_of(base2)->pointer_to.has_value());
  EXPECT_TRUE(st.get_type_of(base5)->pointer_to.has_value());
}
