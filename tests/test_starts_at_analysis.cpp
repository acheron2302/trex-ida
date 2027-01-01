// Unit tests for CoLocated/Constraint debug output and aggregate base collection.

#include <gtest/gtest.h>

#include <memory>

#include <trex/containers.hpp>
#include <trex/il.hpp>
#include <trex/ssa.hpp>
#include <trex/starts_at_analysis.hpp>
#include <trex/structural.hpp>

namespace {

trex::ssa::Variable ssa_var(std::size_t idx)
{
  return trex::ssa::Variable::variable(trex::ssa::SSAVariable(idx));
}

} // namespace

TEST(StartsAtAnalysis, ConstraintDebugStringsAndOrdering)
{
  const auto v1 = ssa_var(1);
  const auto v2 = ssa_var(2);
  const auto v3 = ssa_var(3);
  const auto off = trex::Constraint::offset_deref(v1, 8, v2);
  const auto dyn = trex::Constraint::non_constant_offset_deref(v1, v3, v2);
  EXPECT_NE(off.debug_string().find("OffsetDeref { t: v1, offset: 8, base_ptr: v2 }"),
            std::string::npos);
  EXPECT_NE(dyn.debug_string().find("NonConstantOffsetDeref { t: v1, offset: v3, base_ptr: v2 }"),
            std::string::npos);
  EXPECT_TRUE(off == off);
  EXPECT_FALSE(off == dyn);
  EXPECT_TRUE(off < dyn);
  EXPECT_FALSE(dyn < off);
}

TEST(StartsAtAnalysis, CoLocatedDebugAndAggregateBaseVariables)
{
  trex::CoLocated located;
  const auto t = ssa_var(1);
  const auto p1 = ssa_var(2);
  const auto p2 = ssa_var(3);
  const auto p3 = ssa_var(4);
  const auto c0 = trex::Constraint::offset_deref(t, 0, p1);
  const auto c8 = trex::Constraint::offset_deref(t, 8, p2);
  const auto cd = trex::Constraint::non_constant_offset_deref(t, ssa_var(9), p3);

  auto add = [&](const trex::Constraint &c, size_t pc) {
    auto entry = located.constraints.entry(c);
    auto &set = entry.or_default();
    set.insert(pc);
  };
  add(c0, 0);
  add(c8, 1);
  add(cd, 2);

  const std::string dbg = located.debug_string();
  EXPECT_NE(dbg.find("CoLocated { constraints: {"), std::string::npos);
  EXPECT_NE(dbg.find("OffsetDeref { t: v1, offset: 8, base_ptr: v3 }"), std::string::npos);
  EXPECT_NE(dbg.find("NonConstantOffsetDeref"), std::string::npos);

  const auto bases = located.get_aggregate_base_variables();
  EXPECT_EQ(bases.size(), (size_t)2);
  // p1 is excluded because its only constraint is at offset 0; p2 and p3 remain.
  for ( const auto &b : bases )
  {
    EXPECT_FALSE(b == p1);
  }
}

TEST(StartsAtAnalysis, AnalyzeFindsDereferencesForLoadAndStore)
{
  trex::Program prog =
      trex::Program::create({ trex::AddressSpace{ "ram", trex::Endian::Little, 8 } });
  prog.begin_function("f", {}, 0x1000);
  // Load from a pointer base.
  prog.add_one_machine_instruction({
    trex::Instruction{ 0x1000, trex::Op(trex::OpKind::Load), trex::Variable::varnode(0, 0, 8),
                       { trex::Variable::deref_varnode(0, 8, 0, 0), trex::Variable::unused() },
                       {} },
  });
  // Store through a pointer base.
  prog.add_one_machine_instruction({
    trex::Instruction{ 0x1010, trex::Op(trex::OpKind::Store), trex::Variable::unused(),
                       { trex::Variable::deref_varnode(0, 16, 0, 0),
                         trex::Variable::varnode(0, 24, 8) },
                       {} },
  });
  prog.end_function();
  auto program = std::make_shared<trex::Program>(std::move(prog));
  auto ssa = std::make_shared<const trex::ssa::SSA>(trex::ssa::SSA::compute_from(program));
  auto st = std::make_shared<trex::StructuralTypes>(ssa);

  // Mark the base variables as pointers so the analysis can follow them.
  for ( size_t pc = 1; pc <= 2; ++pc )
  {
    const trex::ssa::Variable base = ssa->get_input_variable(pc, 0);
    st->capability_integer_op(base, trex::IntegerOp::Add, 8);
    const auto idx = *st->get_type_index(base);
    st->types.get_mut(idx).pointer_to = st->types.insert_default();
  }

  trex::CoLocated located = trex::CoLocated::analyze(st);
  EXPECT_FALSE(located.constraints.is_empty());
  EXPECT_NE(located.debug_string().find("OffsetDeref"), std::string::npos);
}
