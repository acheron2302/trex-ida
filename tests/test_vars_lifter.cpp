// Unit tests for `lift_variable_map_from_vars_text` (vars_lifter.cpp).

#include <gtest/gtest.h>

#include <cstdint>
#include <memory>
#include <string>

#include <trex/error.hpp>
#include <trex/il.hpp>
#include <trex/lifted_frontend.hpp>

namespace {

std::shared_ptr<trex::Program> make_program()
{
  trex::Program prog =
      trex::Program::create({ trex::AddressSpace{ "ram", trex::Endian::Little, 8 } });
  prog.begin_function("f", {}, 0x1000);
  prog.add_one_machine_instruction({
    trex::Instruction{ 0x1000, trex::Op(trex::OpKind::Nop), trex::Variable::unused(),
                       { trex::Variable::unused(), trex::Variable::unused() }, {} },
  });
  prog.end_function();
  return std::make_shared<trex::Program>(std::move(prog));
}

std::string header()
{
  return "PROGRAM\nname\tf\nstack_pointer\trsp\t(ram, 0x100, 8)\n\nVARIABLES\n";
}

} // namespace

TEST(VarsLifter, ParsesVarnodesStackSpaceUnknownSpaceAndDuplicateNames)
{
  const std::string text = header() +
      "\td@f@0000000000001000\n"
      "\t\t(ram, 0x0, 8)\n"
      "\t\t(stack, 0x8, 4)\n"
      "\t\t(bogus, 0x1, 2)\n"
      "\tb@f@0000000000001000\r\n"
      "\t\t(ram, 0x10, 8)\r\n"
      "\tc@g@0000000000009999\n"
      "\t\t(ram, 0x20, 8)\n"
      "\ta@f@0000000000001000\n"
      "\t\t(ram, 0x30, 8)\n";
  const auto prog = make_program();
  const trex::ILVariableMap vars = trex::lift_variable_map_from_vars_text(text, prog);
  EXPECT_EQ(vars.stack_pointer.first, std::string("rsp"));
  EXPECT_EQ(vars.stack_pointer.second.kind, trex::VarKind::Varnode);

  const trex::ExternalVariable ev_d("d@f@0000000000001000");
  const auto it = vars.varmap.find(ev_d);
  ASSERT_NE(it, vars.varmap.end());
  ASSERT_EQ(it->second.second.size(), (size_t)2);
  ASSERT_EQ(it->second.second[0].kind, trex::VarKind::Varnode);
  EXPECT_EQ(it->second.second[0].address_space_idx, (size_t)0);
  EXPECT_EQ(it->second.second[0].offset, (size_t)0);
  ASSERT_EQ(it->second.second[1].kind, trex::VarKind::StackVariable);
  EXPECT_EQ(it->second.second[1].stack_offset, (int64_t)8);
  EXPECT_EQ(it->second.second[1].var_size, (size_t)4);
  const auto it_a = vars.varmap.find(trex::ExternalVariable("a@f@0000000000001000"));
  ASSERT_NE(it_a, vars.varmap.end());
  ASSERT_EQ(it_a->second.second.size(), (size_t)1);
  EXPECT_EQ(it_a->second.second[0].offset, (size_t)0x30);
  EXPECT_TRUE(vars.varmap.contains(trex::ExternalVariable("b@f@0000000000001000")));
  EXPECT_FALSE(vars.varmap.contains(trex::ExternalVariable("c@g@0000000000009999")));
}

TEST(VarsLifter, LogsNameAddressMismatchAndUnknownFunction)
{
  const std::string text = header() +
      "\tx@f@0000000000002000\n"
      "\t\t(ram, 0x0, 8)\n"
      "\ty@g@0000000000001000\n"
      "\t\t(ram, 0x8, 8)\n";
  const auto prog = make_program();
  const trex::ILVariableMap vars = trex::lift_variable_map_from_vars_text(text, prog);
  EXPECT_TRUE(vars.varmap.contains(trex::ExternalVariable("x@f@0000000000002000")));
  EXPECT_TRUE(vars.varmap.contains(trex::ExternalVariable("y@g@0000000000001000")));
}

TEST(VarsLifter, EmptyVariablesSectionIsAccepted)
{
  const auto prog = make_program();
  const trex::ILVariableMap vars =
      trex::lift_variable_map_from_vars_text(header() + "\n", prog);
  EXPECT_TRUE(vars.varmap.empty());
}

TEST(VarsLifter, RejectsMalformedVarsText)
{
  const auto prog = make_program();
  EXPECT_THROW(trex::lift_variable_map_from_vars_text("", prog), trex::InvariantError);
  EXPECT_THROW(trex::lift_variable_map_from_vars_text("PROGRAM\nname\tf\n", prog),
               trex::InvariantError);
  EXPECT_THROW(trex::lift_variable_map_from_vars_text(
                   "PROGRAM\nname\tf\nstack_pointer\trsp\t(ram, 0x100, 8)\n\n", prog),
               trex::InvariantError);
  EXPECT_THROW(trex::lift_variable_map_from_vars_text(
                   header() + "\t\t(ram, 0x0, 8)\n", prog),
               trex::InvariantError);
  EXPECT_THROW(trex::lift_variable_map_from_vars_text(
                   header() + "x@f@0000000000001000\n", prog),
               trex::InvariantError);
  EXPECT_THROW(trex::lift_variable_map_from_vars_text(
                   header() + "\ta@f\n", prog),
               trex::InvariantError);
  EXPECT_THROW(trex::lift_variable_map_from_vars_text(
                   header() + "\ta@f@zz\n", prog),
               trex::InvariantError);
  EXPECT_THROW(trex::lift_variable_map_from_vars_text(
                   header() + "\ta@f@0x\n", prog),
               trex::InvariantError);
  EXPECT_THROW(trex::lift_variable_map_from_vars_text(
                   header() + "\ta@f@0000000000001000\n\t\t(ram, 0x0, zz)\n", prog),
               trex::InvariantError);
  EXPECT_THROW(trex::lift_variable_map_from_vars_text(
                   header() + "\ta@f@0000000000001000\n\t\t(ram, 0x, 8)\n", prog),
               trex::InvariantError);
  EXPECT_THROW(trex::lift_variable_map_from_vars_text(
                   header() + "\ta@f@0000000000001000\n\t\t(ram, 0x1)\n", prog),
               trex::InvariantError);
  EXPECT_THROW(trex::lift_variable_map_from_vars_text(
                   header() + "\ta@f@0000000000001000\n\t\t(ram, 1, 8)\n", prog),
               trex::InvariantError);
  EXPECT_THROW(trex::lift_variable_map_from_vars_text("PROGRAM\nbad\n", prog),
               trex::InvariantError);
  EXPECT_THROW(trex::lift_variable_map_from_vars_text("PROGRAM\nname\tf\nbad\n", prog),
               trex::InvariantError);
  EXPECT_THROW(trex::lift_variable_map_from_vars_text(
                   "PROGRAM\nname\tf\nstack_pointer\n\nVARIABLES\n", prog),
               trex::InvariantError);
}
