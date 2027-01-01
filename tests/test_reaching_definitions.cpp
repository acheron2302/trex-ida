// Unit tests for `ReachingDefinitionsElement`'s call-shape kill rules and clone/equality.

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <memory>

#include <trex/dataflow.hpp>
#include <trex/il.hpp>
#include <trex/reaching_definitions.hpp>

namespace {

using trex::Variable;

std::shared_ptr<trex::Program> build_call_program()
{
  using namespace trex;
  Program prog = Program::create({ AddressSpace{ "ram", Endian::Little, 8 } });
  prog.begin_function("f", { Variable::varnode(0, 0, 8) }, 0x1000);
  prog.add_one_machine_instruction({
    Instruction{ 0x1000, Op(OpKind::Copy), Variable::varnode(0, 0, 8),
                 { Variable::constant(1, 8), Variable::unused() }, {} },
  });
  prog.add_one_machine_instruction({
    Instruction{ 0x1010, Op(OpKind::Copy), Variable::varnode(0, 8, 8),
                 { Variable::constant(2, 8), Variable::unused() }, {} },
  });
  // CallWithFallthrough: caller wants the unaffected var (offset 0) preserved while
  // the other definition is clobbered.
  prog.add_one_machine_instruction({
    Instruction{ 0x1020, Op(OpKind::CallWithFallthrough), Variable::unused(),
                 { Variable::machine_address(0x2000), Variable::unused() }, {} },
  });
  // CallWithFallthroughIndirect: kill everything.
  prog.add_one_machine_instruction({
    Instruction{ 0x1030, Op(OpKind::CallWithFallthroughIndirect), Variable::unused(),
                 { Variable::varnode(0, 16, 8), Variable::unused() }, {} },
  });
  // CallWithNoFallthrough / Indirect: nothing to do.
  prog.add_one_machine_instruction({
    Instruction{ 0x1040, Op(OpKind::CallWithNoFallthrough), Variable::unused(),
                 { Variable::machine_address(0x2000), Variable::unused() }, {} },
  });
  prog.add_one_machine_instruction({
    Instruction{ 0x1050, Op(OpKind::CallWithNoFallthroughIndirect), Variable::unused(),
                 { Variable::varnode(0, 24, 8), Variable::unused() }, {} },
  });
  prog.end_function();
  return std::make_shared<Program>(std::move(prog));
}

} // namespace

TEST(ReachingDefinitions, AnalyzeHandlesEveryCallShape)
{
  const auto program = build_call_program();
  const auto summary = trex::ProgramSummary::compute_from(program);
  ASSERT_EQ(summary->outputs.size(), program->instructions.size());

  const trex::DataFlow flow =
      trex::DataFlow::analyze<trex::ReachingDefinitionsElement>(summary, 0);
  ASSERT_FALSE(flow.outs.is_empty());
}

TEST(ReachingDefinitions, CloneAndEqualsCompareDefinitions)
{
  trex::ReachingDefinitionsElement original;
  auto defs = std::make_shared<trex::unordered::UnorderedSet<trex::ProgPoint>>();
  defs->insert(trex::ProgPoint::insn(3));
  original.defs[trex::ASLocation(0, 0)] = defs;

  std::unique_ptr<trex::DataFlowElement> cloned = original.clone();
  ASSERT_NE(cloned, nullptr);
  EXPECT_TRUE(original.equals(*cloned));
  EXPECT_FALSE(cloned->equals(*std::make_unique<trex::ReachingDefinitionsElement>()));

  auto other_set = std::make_shared<trex::unordered::UnorderedSet<trex::ProgPoint>>();
  other_set->insert(trex::ProgPoint::insn(4));
  trex::ReachingDefinitionsElement different;
  different.defs[trex::ASLocation(0, 0)] = other_set;
  EXPECT_FALSE(original.equals(different));

  trex::ReachingDefinitionsElement empty_a;
  trex::ReachingDefinitionsElement empty_b;
  EXPECT_TRUE(empty_a.equals(empty_b));
}
