// Unit tests for the native-type planner (src/plugin/type_plan.cpp).
//
// Every case here builds a small structural type by hand, runs it through the real printer
// (which is what rounds the types to C primitives and issues the `tN` names) and then through
// `plan::build_plan`, so the assertions are about the pipeline the plugin actually runs.
//
// The shapes below are chosen to pin the behaviour the old text round trip got wrong: offsets
// are the bytes the printer wrote (decimal), unrepresentable members become gaps with an exact
// extent instead of being dropped, floats and the other widened scalars stay real members, and
// unions/flexible arrays keep their shape.

#include <gtest/gtest.h>

#include <cstddef>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#include <trex/aggregate_types.hpp>
#include <trex/c_type_printer.hpp>
#include <trex/il.hpp>
#include <trex/lifted_frontend.hpp>
#include <trex/pipeline.hpp>
#include <trex/serialize_structural.hpp>
#include <trex/starts_at_analysis.hpp>
#include <trex/structural.hpp>
#include <trex/type_rounding.hpp>

#include "plugin/type_plan.hpp"

namespace
{

using trex::Container;
using trex::ExternalVariable;
using trex::FloatOp;
using trex::Index;
using trex::IndexMap;
using trex::IntegerOp;
using trex::PrintableCTypes;
using trex::SerializableStructuralTypes;
using trex::StructuralType;

using trexida::plan::PlannedAggregate;
using trexida::plan::PlannedMember;
using trexida::plan::TypePlan;

/// A type that only ever had `size` bytes copied.
StructuralType sized(std::size_t size)
{
  StructuralType t;
  t.upper_bound_size = size;
  t.copy_sizes.insert(size);
  return t;
}

/// A type seen doing `size`-byte integer arithmetic.
StructuralType int_of(std::size_t size)
{
  StructuralType t = sized(size);
  t.integer_ops.insert({ IntegerOp::Add, size });
  return t;
}

/// A type seen doing `size`-byte floating arithmetic.
StructuralType float_of(std::size_t size)
{
  StructuralType t = sized(size);
  t.float_ops.insert({ FloatOp::Add, size });
  return t;
}

/// Everything a case built, ready to be planned.
struct Fixture
{
  SerializableStructuralTypes<ExternalVariable> stypes;
  PrintableCTypes<ExternalVariable> printer;
  explicit Fixture(std::map<ExternalVariable, Index> varmap, Container<StructuralType> types)
    : stypes(std::move(varmap), IndexMap<std::string>(), std::move(types))
    , printer(stypes)
  {
  }

  TypePlan plan() const { return trexida::plan::build_plan(stypes, printer, 8); }
};

const PlannedAggregate *find_aggregate(const TypePlan &plan, const std::string &name)
{
  for ( const PlannedAggregate &a : plan.aggregates )
    if ( a.name == name )
      return &a;
  return nullptr;
}

const PlannedMember *find_member(const PlannedAggregate &agg, const std::string &name)
{
  for ( const PlannedMember &m : agg.members )
    if ( m.name == name )
      return &m;
  return nullptr;
}

/// Read a fixture file into memory (mirrors the helper the printer tests use).
std::string read_text_file(const std::string &path)
{
  std::ifstream f(path, std::ios::binary);
  if ( !f )
    throw std::runtime_error("could not read " + path);
  std::ostringstream ss;
  ss << f.rdbuf();
  return ss.str();
}

/// The plan of the .lifted fixture the plugin's own e2e and the differential oracle use.
SerializableStructuralTypes<ExternalVariable> linked_list_fixture()
{
  std::shared_ptr<trex::Program> prog = trex::lift_program_from_lifted_text(
    read_text_file(std::string(TREX_FIXTURE_DIR) + "/test-linked-list-slot1.lifted"));
  trex::ILVariableMap vars = trex::lift_variable_map_from_vars_text(
    read_text_file(std::string(TREX_FIXTURE_DIR) + "/test-linked-list-slot1.vars"), prog);

  trex::StructuralTypes types = trex::infer_structural_types(prog);
  std::shared_ptr<trex::StructuralTypes> inferred =
    std::make_shared<trex::StructuralTypes>(std::move(types));
  std::shared_ptr<trex::CoLocated> colocated =
    std::make_shared<trex::CoLocated>(trex::CoLocated::analyze(inferred));
  trex::AggregateTypes aggregate = trex::AggregateTypes::analyze(colocated);
  trex::StructuralTypes structured = aggregate.to_structural_types();

  SerializableStructuralTypes<ExternalVariable> serializable
    = trex::serialize_structural_types(structured, std::optional<trex::ILVariableMap>(vars));
  trex::round_up_to_c_types(serializable.types_mut());
  return serializable;
}

} // namespace

// ---------------------------------------------------------------------------
// Offsets
// ---------------------------------------------------------------------------

TEST(TypePlan, plan_member_offsets_are_decimal)
{
  // A struct with members at 0, 8 and 16. The old text path decoded the `field_16` suffix with
  // strtoull(..., 16) and placed that member at 22 bytes; the planner reads the byte offsets the
  // printer actually stored.
  Container<StructuralType> types;
  Index f4 = types.insert(float_of(4));
  Index i16 = types.insert(int_of(16));
  StructuralType agg = sized(24);
  agg.colocated_struct_fields[8] = f4;
  agg.colocated_struct_fields[16] = i16;
  Index a = types.insert(agg);

  Fixture fx({ { ExternalVariable("v@f@00001000"), a } }, std::move(types));
  const TypePlan plan = fx.plan();

  const PlannedAggregate *t1 = find_aggregate(plan, "t1");
  ASSERT_TRUE(t1 != nullptr);
  const PlannedMember *f8 = find_member(*t1, "field_8");
  ASSERT_NE(f8, nullptr);
  ASSERT_EQ(f8->offset, (std::size_t)8);
  const PlannedMember *f16 = find_member(*t1, "field_16");
  ASSERT_NE(f16, nullptr);
  ASSERT_EQ(f16->offset, (std::size_t)16);

  // Offsets are strictly ascending and no member is placed by a hex-decoded name.
  for ( std::size_t i = 1; i < t1->members.size(); ++i )
    ASSERT_TRUE(t1->members[i - 1].offset < t1->members[i].offset);
}

TEST(TypePlan, plan_preserves_later_offsets)
{
  // 0 (real), 8 (gap: `void`), 16 (real). The gap must not shift the third member.
  Container<StructuralType> types;
  Index blank = types.insert(StructuralType());
  Index i4 = types.insert(int_of(4));
  StructuralType agg = sized(8);
  agg.integer_ops.insert({ IntegerOp::Add, 8 });
  agg.colocated_struct_fields[8] = blank;
  agg.colocated_struct_fields[16] = i4;
  Index a = types.insert(agg);

  Fixture fx({ { ExternalVariable("v@f@00001000"), a } }, std::move(types));
  const TypePlan plan = fx.plan();

  const PlannedAggregate *t1 = find_aggregate(plan, "t1");
  ASSERT_TRUE(t1 != nullptr);
  ASSERT_EQ(t1->members.size(), (std::size_t)3);
  ASSERT_EQ(t1->members[0].offset, (std::size_t)0);
  ASSERT_EQ(t1->members[0].is_gap, false);
  ASSERT_EQ(t1->members[1].offset, (std::size_t)8);
  ASSERT_EQ(t1->members[1].is_gap, true);
  ASSERT_EQ(t1->members[2].offset, (std::size_t)16);
  ASSERT_EQ(t1->members[2].is_gap, false);
}

TEST(TypePlan, plan_survives_a_live_index_the_printer_never_named)
{
  // `round_up_to_c_types` replaces a type with the primitive it rounded to. The replacement is a
  // bare primitive, so it carries no `colocated_struct_fields` edge of its own; the rounding
  // re-attaches them, so the aggregate keeps its field and the printer names both indices. This
  // test guards the planner against asking the printer for the name of a live index that the
  // printer never reached (`ext_type_name_at` is fatal on those, aborting the whole plugin run).
  Container<StructuralType> types;

  StructuralType field;
  field.upper_bound_size = 4;
  field.copy_sizes.insert(4);
  Index f = types.insert(field);

  // The aggregate rounds to a single 8-byte primitive.
  StructuralType agg;
  agg.upper_bound_size = 8;
  agg.copy_sizes.insert(8);
  agg.colocated_struct_fields[0] = f;
  Index a = types.insert(agg);

  std::map<ExternalVariable, Index> varmap;
  varmap.emplace(ExternalVariable("v:f@00001000"), a);

  // The ctor garbage-collects against the varmap roots, so both indices are live.
  SerializableStructuralTypes<ExternalVariable> st(
      varmap, IndexMap<std::string>(), std::move(types));
  trex::round_up_to_c_types(st.types_mut());

  // The edge survives the rounding, so both indices stay reachable and get named.
  PrintableCTypes<ExternalVariable> printer(st);
  ASSERT_TRUE(st.types().currently_alive_canon_indices_iter().size() == 2);
  ASSERT_TRUE(printer.named_indices().size() == 2);

  // Planning must not throw, and the aggregate must still be planned.
  const TypePlan plan = trexida::plan::build_plan(st, printer, 8);
  ASSERT_TRUE(plan.variable_types.size() == 1);
  ASSERT_EQ(plan.variable_types[0].name, std::string("v:f@00001000"));
}

TEST(TypePlan, plan_fixture_offsets_are_decimal)
{
  // The same property on the fixture the plugin ships: `struct t1 { t1* field_0; int32_t
  // field_8; }` must plan at byte offsets 0 and 8.
  const SerializableStructuralTypes<ExternalVariable> st = linked_list_fixture();
  PrintableCTypes<ExternalVariable> printer(st);
  const TypePlan plan = trexida::plan::build_plan(st, printer, 8);

  const PlannedAggregate *t1 = find_aggregate(plan, "t1");
  ASSERT_TRUE(t1 != nullptr);
  ASSERT_EQ(t1->members.size(), (std::size_t)2);
  ASSERT_EQ(t1->members[0].offset, (std::size_t)0);
  ASSERT_EQ(t1->members[0].type_spelling, std::string("t1*"));
  ASSERT_EQ(t1->members[1].offset, (std::size_t)8);
  ASSERT_EQ(t1->members[1].type_spelling, std::string("int32_t"));
  ASSERT_EQ(t1->size_known, true);
  ASSERT_EQ(t1->size, (std::size_t)12); // 8-byte pointer at 0 + 4-byte int at 8
}

// ---------------------------------------------------------------------------
// Representability
// ---------------------------------------------------------------------------

TEST(TypePlan, plan_float_member_is_representable)
{
  // The old scalar-size tables had no entry for float/double/bool, so such a member was dropped
  // or turned into padding.
  Container<StructuralType> types;
  Index d8 = types.insert(float_of(8));
  Index f4 = types.insert(float_of(4));
  StructuralType agg = sized(24);
  agg.colocated_struct_fields[8] = d8;
  agg.colocated_struct_fields[16] = f4;
  Index a = types.insert(agg);

  Fixture fx({ { ExternalVariable("v@f@00001000"), a } }, std::move(types));
  const TypePlan plan = fx.plan();

  const PlannedAggregate *t1 = find_aggregate(plan, "t1");
  ASSERT_TRUE(t1 != nullptr);
  const PlannedMember *at8 = find_member(*t1, "field_8");
  const PlannedMember *at16 = find_member(*t1, "field_16");
  ASSERT_TRUE(at8 != nullptr);
  ASSERT_TRUE(at16 != nullptr);
  ASSERT_EQ(at8->type_spelling, std::string("double"));
  ASSERT_EQ(at8->is_gap, false);
  ASSERT_EQ(at8->extent, (std::size_t)8);
  ASSERT_EQ(at16->type_spelling, std::string("float"));
  ASSERT_EQ(at16->is_gap, false);
  ASSERT_EQ(at16->extent, (std::size_t)4);
}

TEST(TypePlan, plan_unknown_member_becomes_gap)
{
  // `void` (and `undefinedN`, and `padding[N]`) carry no type information; the member keeps its
  // bytes as a gap of exactly the slot extent.
  Container<StructuralType> types;
  Index blank = types.insert(StructuralType());
  Index i4 = types.insert(int_of(4));
  StructuralType agg = sized(8);
  agg.integer_ops.insert({ IntegerOp::Add, 8 });
  agg.colocated_struct_fields[8] = blank;
  agg.colocated_struct_fields[16] = i4;
  Index a = types.insert(agg);

  Fixture fx({ { ExternalVariable("v@f@00001000"), a } }, std::move(types));
  const TypePlan plan = fx.plan();

  const PlannedAggregate *t1 = find_aggregate(plan, "t1");
  ASSERT_TRUE(t1 != nullptr);
  const PlannedMember *gap = find_member(*t1, "gap_field_8");
  ASSERT_TRUE(gap != nullptr);
  ASSERT_EQ(gap->offset, (std::size_t)8);
  ASSERT_EQ(gap->extent, (std::size_t)8); // 16 - 8: the slot, not the aggregate total
  ASSERT_EQ(plan.gap_members, (std::size_t)1);
}

TEST(TypePlan, plan_head_that_collides_with_a_field_is_dropped)
{
  // `padding[N]` carries the width the analysis saw, but when the aggregate's *own* type is that
  // padding it is the head and describes the whole aggregate: here N is 20 while the first real
  // field sits at 4. Keeping it would place the head on top of `field_4`, which IDA refuses
  // ("overlaps with other members"). The head is dropped, its bytes become a leading gap, and the
  // aggregate's own 20 bytes stay fully accounted for.
  Container<StructuralType> types;
  Index i4 = types.insert(int_of(4));
  StructuralType agg;
  agg.colocated_struct_fields[4] = i4;
  agg.copy_sizes.insert(20);
  Index a = types.insert(agg);

  Fixture fx({ { ExternalVariable("v:f@00001000"), a } }, std::move(types));
  const TypePlan plan = fx.plan();

  const PlannedAggregate *t1 = find_aggregate(plan, "t1");
  ASSERT_TRUE(t1 != nullptr);
  // The head claimed 20 bytes while the first field starts at 4, so it is dropped as a summary and
  // its bytes become a leading gap.
  const PlannedMember *head = &t1->members[0];
  ASSERT_EQ(head->is_gap, true);
  ASSERT_EQ(head->extent, (std::size_t)4);
  ASSERT_EQ(head->offset, (std::size_t)0);

  // The real member after it is untouched.
  const PlannedMember *at4 = find_member(*t1, "field_4");
  ASSERT_TRUE(at4 != nullptr);
  ASSERT_EQ(at4->offset, (std::size_t)4);
  ASSERT_EQ(at4->is_gap, false);

  // And the aggregate's own 20 bytes are still fully accounted for.
  ASSERT_EQ(t1->size_known, true);
  ASSERT_EQ(t1->size, (std::size_t)20);
  const PlannedMember *tail = &t1->members.back();
  ASSERT_EQ(tail->is_gap, true);
  ASSERT_EQ(tail->offset, (std::size_t)8);
  ASSERT_EQ(tail->extent, (std::size_t)12);
}

TEST(TypePlan, plan_drops_unknown_extent)
{
  // Nothing about the aggregate or its last field has an observed size, so the trailing
  // `void` member has no extent to be a gap of and is dropped instead of shifting the layout.
  Container<StructuralType> types;
  Index blank = types.insert(StructuralType());
  Index i4 = types.insert(int_of(4));
  StructuralType agg;
  agg.colocated_struct_fields[4] = i4;
  agg.colocated_struct_fields[8] = blank;
  Index a = types.insert(agg);

  Fixture fx({ { ExternalVariable("v@f@00001000"), a } }, std::move(types));
  const TypePlan plan = fx.plan();

  const PlannedAggregate *t1 = find_aggregate(plan, "t1");
  ASSERT_TRUE(t1 != nullptr);
  ASSERT_EQ(t1->size_known, false);
  ASSERT_TRUE(find_member(*t1, "field_8") == nullptr);
  ASSERT_TRUE(find_member(*t1, "gap_field_8") == nullptr);
  ASSERT_EQ(plan.dropped_members, (std::size_t)1);
  // The members before it are untouched.
  const PlannedMember *f4 = find_member(*t1, "field_4");
  ASSERT_NE(f4, nullptr);
  ASSERT_EQ(f4->offset, (std::size_t)4);
}

// ---------------------------------------------------------------------------
// Aggregates
// ---------------------------------------------------------------------------

TEST(TypePlan, plan_union_alternatives_at_zero)
{
  // A type with both 4-byte integer and 4-byte floating capabilities rounds to two primitives,
  // which the printer emits as a union.
  Container<StructuralType> types;
  StructuralType both = sized(4);
  both.integer_ops.insert({ IntegerOp::Add, 4 });
  both.float_ops.insert({ FloatOp::Add, 4 });
  Index u = types.insert(both);
  StructuralType holder = sized(16);
  holder.colocated_struct_fields[8] = u;
  Index h = types.insert(holder);

  Fixture fx({ { ExternalVariable("v@f@00001000"), h } }, std::move(types));
  const TypePlan plan = fx.plan();

  const PlannedAggregate *t3 = find_aggregate(plan, "t3");
  ASSERT_TRUE(t3 != nullptr);
  ASSERT_EQ(t3->is_union, true);
  ASSERT_EQ(t3->members.size(), (std::size_t)2);
  ASSERT_EQ(t3->members[0].name, std::string("alt_0"));
  ASSERT_EQ(t3->members[1].name, std::string("alt_1"));
  for ( const PlannedMember &m : t3->members )
    ASSERT_EQ(m.offset, (std::size_t)0);

  // A struct holding that union by value must be created after it.
  const PlannedAggregate *t1 = find_aggregate(plan, "t1");
  ASSERT_TRUE(t1 != nullptr);
  std::size_t pos_union = 0, pos_holder = 0;
  for ( std::size_t i = 0; i < plan.aggregates.size(); ++i )
  {
    if ( plan.aggregates[i].name == "t3" ) pos_union = i;
    if ( plan.aggregates[i].name == "t1" ) pos_holder = i;
  }
  ASSERT_TRUE(pos_union < pos_holder);
}

TEST(TypePlan, plan_union_gap_alternative_at_zero)
{
  // A field only ever seen being copied in 12-byte chunks has no primitive to describe it, so
  // the printer offers `long double` *or* `padding[12]` - a union with one gap alternative. The
  // gap covers the union's own bytes and, like every alternative, starts at 0.
  Container<StructuralType> types;
  Index wide = types.insert(sized(12));
  Index i4 = types.insert(int_of(4));
  StructuralType agg = sized(8);
  agg.integer_ops.insert({ IntegerOp::Add, 8 });
  agg.colocated_struct_fields[8] = wide;
  agg.colocated_struct_fields[16] = i4;
  Index a = types.insert(agg);

  Fixture fx({ { ExternalVariable("v@f@00001000"), a } }, std::move(types));
  const TypePlan plan = fx.plan();

  const PlannedAggregate *t3 = find_aggregate(plan, "t3");
  ASSERT_TRUE(t3 != nullptr);
  ASSERT_EQ(t3->is_union, true);
  ASSERT_EQ(t3->members.size(), (std::size_t)2);

  const PlannedMember *real = find_member(*t3, "alt_0");
  ASSERT_TRUE(real != nullptr);
  ASSERT_EQ(real->is_gap, false);
  ASSERT_EQ(real->offset, (std::size_t)0);

  const PlannedMember *gap = find_member(*t3, "gap_alt_1");
  ASSERT_TRUE(gap != nullptr);
  ASSERT_EQ(gap->is_gap, true);
  ASSERT_EQ(gap->offset, (std::size_t)0);
  ASSERT_EQ(gap->extent, (std::size_t)12); // padding[12]: N is authoritative
  ASSERT_EQ(plan.gap_members, (std::size_t)1);
}

TEST(TypePlan, plan_flexible_array_is_sized_when_the_total_is_known)
{
  // A struct whose last colocated field is the struct itself prints as `T[]`. When the aggregate's
  // total is known the slot bounds that array, so it becomes `T[slot]` and covers the tail — a
  // zero-length member there would leave the aggregate's own bytes unaccounted for. Only an
  // unbounded trailing `T[]` (no known total) stays zero-length, and that is what
  // `build_member_type` emits `nelems == 0` for.
  Container<StructuralType> types;
  StructuralType flex;
  flex.observed_array = true;
  Index f = types.insert(flex);
  types.get_mut(f).colocated_struct_fields[4] = f;
  StructuralType holder = sized(24);
  holder.colocated_struct_fields[8] = f;
  Index h = types.insert(holder);

  Fixture fx({ { ExternalVariable("v@f@00001000"), h } }, std::move(types));
  const TypePlan plan = fx.plan();

  const PlannedAggregate *t1 = find_aggregate(plan, "t1");
  ASSERT_TRUE(t1 != nullptr);
  const PlannedMember *last = &t1->members.back();
  ASSERT_EQ(last->offset, (std::size_t)8);
  ASSERT_EQ(last->is_flexible_array, true);
  ASSERT_EQ(last->extent, (std::size_t)16); // 24 - 8
  ASSERT_EQ(last->is_gap, false);
  // Nothing may follow it: it already reaches the aggregate's end.
  for ( const PlannedMember &m : t1->members )
    if ( m.is_flexible_array )
      ASSERT_TRUE(&m == last);
}

TEST(TypePlan, plan_member_after_a_self_field_keeps_its_own_width)
{
  // The printer drops self-referential fields from the field list (c_type_printer.cpp), so the
  // planner must map a printed field to its co-located type *by offset*. A positional mapping
  // reads the width of a different field, and the member behind a dropped self field would be
  // planned with the self type's width instead of its own.
  Container<StructuralType> types;
  Index i4 = types.insert(int_of(4));
  StructuralType agg = sized(24);
  Index a = types.insert(agg);
  types.get_mut(a).colocated_struct_fields[0] = a;  // the struct itself
  types.get_mut(a).colocated_struct_fields[8] = i4;  // an int32 behind it
  types.get_mut(a).colocated_struct_fields[16] = a;  // and the struct itself again

  Fixture fx({ { ExternalVariable("v@f@00001000"), a } }, std::move(types));
  const TypePlan plan = fx.plan();

  const PlannedAggregate *t1 = find_aggregate(plan, "t1");
  ASSERT_TRUE(t1 != nullptr);

  // The member behind the dropped self field keeps its own width and type.
  const PlannedMember *m8 = find_member(*t1, "field_8");
  ASSERT_TRUE(m8 != nullptr);
  ASSERT_EQ(m8->offset, (std::size_t)8);
  ASSERT_EQ(m8->extent, (std::size_t)4);
  ASSERT_EQ(m8->type_spelling, std::string("int32_t"));

  // The bytes the dropped head covered are a gap of the pointer width.
  const PlannedMember *m0 = find_member(*t1, "gap_field_0");
  ASSERT_TRUE(m0 != nullptr);
  ASSERT_EQ(m0->offset, (std::size_t)0);
  ASSERT_EQ(m0->extent, (std::size_t)8);
  ASSERT_EQ(m0->is_gap, true);
}

// ---------------------------------------------------------------------------
// Variables
// ---------------------------------------------------------------------------
TEST(TypePlan, plan_no_type_info_variables)
{
  // The rule run_apply() has always applied: `void` / `undefined*` / `padding*` (and an empty
  // spelling) are not applied at all - the variable keeps IDA's own type.
  ASSERT_EQ(trexida::plan::has_type_information(""), false);
  ASSERT_EQ(trexida::plan::has_type_information("void"), false);
  ASSERT_EQ(trexida::plan::has_type_information("undefined"), false);
  ASSERT_EQ(trexida::plan::has_type_information("undefined4"), false);
  ASSERT_EQ(trexida::plan::has_type_information("padding"), false);
  ASSERT_EQ(trexida::plan::has_type_information("padding[4]"), false);

  ASSERT_EQ(trexida::plan::has_type_information("t1*"), true);
  ASSERT_EQ(trexida::plan::has_type_information("int32_t"), true);
  ASSERT_EQ(trexida::plan::has_type_information("t3"), true);
  ASSERT_EQ(trexida::plan::has_type_information("void*"), true);

  // The fixture's two variables are real pointers and must be planned as applicable.
  const SerializableStructuralTypes<ExternalVariable> st = linked_list_fixture();
  PrintableCTypes<ExternalVariable> printer(st);
  const TypePlan plan = trexida::plan::build_plan(st, printer, 8);

  ASSERT_EQ(plan.variable_types.size(), (std::size_t)2);
  for ( const trexida::plan::PlannedVariable &v : plan.variable_types )
  {
    ASSERT_EQ(v.has_type_info, true);
    ASSERT_EQ(v.spelling, std::string("t1*"));
  }
}