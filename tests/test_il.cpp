// Unit tests for IL values, instruction validation, and Program helpers.

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <trex/error.hpp>
#include <trex/il.hpp>
#include <trex/inference_config.hpp>

namespace {

using trex::Instruction;
using trex::Op;
using trex::OpKind;
using trex::OpKind::Nop;
using trex::Variable;
using trex::VarKind;

struct ConfigGuard
{
  trex::InferenceConfig saved;
  ConfigGuard() : saved(trex::config()) {}
  ~ConfigGuard() { trex::config() = saved; }
};

Instruction ins(OpKind kind, Variable out, Variable in0, Variable in1)
{
  Instruction i;
  i.address = 0x1000;
  i.op = Op(kind);
  i.output = out;
  i.inputs[0] = in0;
  i.inputs[1] = in1;
  return i;
}

Variable v8(size_t off) { return Variable::varnode(0, off, 8); }
Variable v4(size_t off) { return Variable::varnode(0, off, 4); }
Variable v1(size_t off) { return Variable::varnode(0, off, 1); }

} // namespace

TEST(IL, OpAndVariableDebugAndOrdering)
{
  EXPECT_EQ(Op(OpKind::Copy).name(), "Copy");
  Op bogus;
  bogus.kind = static_cast<OpKind>(9999);
  EXPECT_EQ(bogus.name(), "Op<9999>");
  EXPECT_EQ(bogus.debug_string(), "Op<9999>");
  EXPECT_NE(Op::scalar_lower(8, trex::VectorScalarOp::FloatAdd).debug_string().find("ScalarLowerOp(8, FloatAdd)"),
            std::string::npos);
  EXPECT_NE(Op::scalar_upper(8, trex::VectorScalarOp::LogicalShiftLeft).debug_string().find(
                "ScalarUpperOp(8, LogicalShiftLeft)"),
            std::string::npos);
  EXPECT_TRUE(Op::packed_vector(8, trex::VectorScalarOp::FloatMul).is_vector());
  EXPECT_FALSE(Op(OpKind::Copy).is_vector());
  EXPECT_TRUE(Op(OpKind::Copy) < Op(OpKind::IntAdd));
  EXPECT_TRUE(Op::scalar_lower(8, trex::VectorScalarOp::FloatAdd)
              < Op::scalar_lower(16, trex::VectorScalarOp::FloatAdd));

  const std::vector<Variable> vars = {
    Variable::unused(),
    v8(8),
    Variable::deref_varnode(0, 8, 0, 16),
    Variable::constant(7, 8),
    Variable::machine_address(0x1234),
    Variable::iladdress(3),
    Variable::iloffset(-4),
    Variable::stack_variable(24, 8),
  };
  for ( size_t i = 0; i < vars.size(); ++i )
  {
    EXPECT_FALSE(vars[i].debug_string().empty());
    EXPECT_TRUE(vars[i] == vars[i]);
    EXPECT_FALSE(vars[i] < vars[i]);
    for ( size_t j = 0; j < vars.size(); ++j )
    {
      if ( i == j )
        continue;
      EXPECT_FALSE(vars[i] == vars[j]);
      EXPECT_EQ(vars[i] < vars[j], i < j);
    }
  }
  EXPECT_EQ(vars[0].try_size(), std::nullopt);
  EXPECT_EQ(vars[1].try_size(), std::optional<size_t>(8));
  EXPECT_EQ(vars[2].try_size(), std::nullopt);
  EXPECT_EQ(vars[3].try_size(), std::optional<size_t>(8));
  EXPECT_EQ(vars[4].try_size(), std::nullopt);
  EXPECT_EQ(vars[5].try_size(), std::nullopt);
  EXPECT_EQ(vars[6].try_size(), std::nullopt);
  EXPECT_EQ(vars[7].try_size(), std::nullopt);
  EXPECT_EQ(vars[1].try_to_aslocation()->offset, (uint64_t)8);
  EXPECT_EQ(vars[2].try_to_aslocation()->offset, (uint64_t)16);
  EXPECT_EQ(vars[0].try_to_aslocation(), std::nullopt);
  EXPECT_THROW(vars[0].to_aslocation(), trex::InvariantError);
  EXPECT_TRUE(vars[0].is_used() == false);
  EXPECT_TRUE(vars[1].is_used() == true);

  // Same-kind ordering distinctions.
  EXPECT_TRUE(Variable::varnode(0, 0, 8) < Variable::varnode(1, 0, 8));
  EXPECT_TRUE(Variable::varnode(0, 0, 8) < Variable::varnode(0, 1, 8));
  EXPECT_TRUE(Variable::varnode(0, 0, 8) < Variable::varnode(0, 0, 16));
  EXPECT_TRUE(Variable::deref_varnode(0, 8, 0, 0) < Variable::deref_varnode(1, 8, 0, 0));
  EXPECT_TRUE(Variable::deref_varnode(0, 8, 0, 0) < Variable::deref_varnode(0, 16, 0, 0));
  EXPECT_TRUE(Variable::deref_varnode(0, 8, 0, 0) < Variable::deref_varnode(0, 8, 1, 0));
  EXPECT_TRUE(Variable::deref_varnode(0, 8, 0, 0) < Variable::deref_varnode(0, 8, 0, 1));
  EXPECT_TRUE(Variable::constant(1, 8) < Variable::constant(2, 8));
  EXPECT_TRUE(Variable::constant(1, 8) < Variable::constant(1, 16));
  EXPECT_TRUE(Variable::machine_address(1) < Variable::machine_address(2));
  EXPECT_TRUE(Variable::iladdress(1) < Variable::iladdress(2));
  EXPECT_TRUE(Variable::iloffset(1) < Variable::iloffset(2));
  EXPECT_TRUE(Variable::stack_variable(1, 8) < Variable::stack_variable(2, 8));
  EXPECT_TRUE(Variable::stack_variable(1, 8) < Variable::stack_variable(1, 16));

  Variable invalid;
  invalid.kind = static_cast<VarKind>(255);
  EXPECT_EQ(invalid.debug_string(), "Variable<?>");
  EXPECT_EQ(invalid.try_size(), std::nullopt);
  EXPECT_EQ(invalid.try_to_aslocation(), std::nullopt);
  EXPECT_FALSE(invalid == invalid);
  EXPECT_FALSE(invalid < invalid);
}

TEST(IL, InstructionValidationCoversErrorsAndSpecialOps)
{
  const Variable unused = Variable::unused();
  auto valid = [](const Instruction &i) { EXPECT_FALSE(i.try_confirm_valid().has_value()); };
  auto invalid = [](const Instruction &i) { EXPECT_TRUE(i.try_confirm_valid().has_value()); };

  // Indirect-target list rejected on non-indirect ops.
  Instruction ind = ins(OpKind::Nop, unused, unused, unused);
  ind.indirect_targets = { v8(0), v8(8) };
  EXPECT_NE(ind.try_confirm_valid()->find("Got indirect targets"), std::string::npos);
  ind.indirect_targets.clear();
  valid(ind);

  // Copy size mismatch and wrong operand patterns.
  valid(ins(OpKind::Copy, v8(0), v8(8), unused));
  invalid(ins(OpKind::Copy, v4(0), v8(8), unused));
  invalid(ins(OpKind::Copy, v8(0), unused, unused));
  invalid(ins(OpKind::Copy, unused, v8(8), unused));

  // BoolNegate enforces output size 1.
  valid(ins(OpKind::BoolNegate, v1(0), v1(8), unused));
  invalid(ins(OpKind::BoolNegate, v8(0), v8(8), unused));

  // Bool binary ops enforce output size 1.
  valid(ins(OpKind::BoolAnd, v1(0), v1(8), v1(16)));
  invalid(ins(OpKind::BoolAnd, v8(0), v1(8), v1(16)));
  valid(ins(OpKind::BoolOr, v1(0), v1(8), v1(16)));
  valid(ins(OpKind::BoolXor, v1(0), v1(8), v1(16)));

  // Float unary/binary/convert/nan.
  valid(ins(OpKind::FloatRound, v8(0), v8(8), unused));
  invalid(ins(OpKind::FloatRound, v4(0), v8(8), unused));
  valid(ins(OpKind::FloatNeg, v8(0), v8(8), unused));
  valid(ins(OpKind::FloatAbs, v8(0), v8(8), unused));
  valid(ins(OpKind::FloatSqrt, v8(0), v8(8), unused));
  valid(ins(OpKind::Int2Float, v4(0), v8(8), unused));
  valid(ins(OpKind::Float2IntTrunc, v8(0), v4(8), unused));
  valid(ins(OpKind::Float2Float, v4(0), v8(8), unused));
  valid(ins(OpKind::FloatIsNan, v1(0), v8(8), unused));
  invalid(ins(OpKind::FloatIsNan, v8(0), v8(8), unused));
  valid(ins(OpKind::Float2Float, v4(0), v8(8), unused));

  // Integer unary, shift, extension, comparison, piece/subpiece.
  valid(ins(OpKind::IntOnesComp, v8(0), v8(8), unused));
  invalid(ins(OpKind::IntOnesComp, v4(0), v8(8), unused));
  valid(ins(OpKind::IntTwosComp, v8(0), v8(8), unused));
  valid(ins(OpKind::IntLeftShift, v8(0), v8(8), v8(16)));
  valid(ins(OpKind::IntURightShift, v8(0), v8(8), v8(16)));
  valid(ins(OpKind::IntSRightShift, v8(0), v8(8), v8(16)));
  valid(ins(OpKind::IntZext, v8(0), v4(8), unused));
  invalid(ins(OpKind::IntZext, v8(0), v8(8), unused));
  valid(ins(OpKind::IntSext, v8(0), v4(8), unused));
  valid(ins(OpKind::IntEqual, v1(0), v8(8), v8(16)));
  invalid(ins(OpKind::IntEqual, v8(0), v8(8), v8(16)));
  valid(ins(OpKind::IntNotEqual, v1(0), v8(8), v8(16)));
  valid(ins(OpKind::IntCarry, v1(0), v8(8), v8(16)));
  valid(ins(OpKind::IntSCarry, v1(0), v8(8), v8(16)));
  valid(ins(OpKind::IntSBorrow, v1(0), v8(8), v8(16)));
  valid(ins(OpKind::IntLess, v1(0), v8(8), v8(16)));
  valid(ins(OpKind::IntSLess, v1(0), v8(8), v8(16)));
  valid(ins(OpKind::Piece, v8(0), v4(8), v4(16)));
  invalid(ins(OpKind::Piece, v4(0), v4(8), v4(16)));
  valid(ins(OpKind::SubPiece, v4(0), v8(8), v8(16)));
  invalid(ins(OpKind::SubPiece, v8(0), v8(8), v8(16)));
  valid(ins(OpKind::Popcount, v4(0), v8(8), unused));

  // Vector operations validate scalar width and divisibility.
  const Op vector_shift = Op::packed_vector(8, trex::VectorScalarOp::LogicalShiftLeft);
  Instruction vshift = ins(OpKind::PackedVectorOp, Variable::varnode(0, 0, 16),
                           Variable::varnode(0, 16, 16), Variable::varnode(0, 32, 16));
  vshift.op = vector_shift;
  valid(vshift);
  Instruction vshift_bad = ins(OpKind::PackedVectorOp, v8(0), v4(8), v8(16));
  vshift_bad.op = vector_shift;
  invalid(vshift_bad);

  Instruction vec = ins(OpKind::ScalarLowerOp, Variable::varnode(0, 0, 16),
                        Variable::varnode(0, 16, 16), Variable::varnode(0, 32, 16));
  vec.op = Op::scalar_lower(8, trex::VectorScalarOp::FloatAdd);
  valid(vec);
  Instruction vec_bad_mul = vec;
  vec_bad_mul.output = Variable::varnode(0, 0, 12);
  vec_bad_mul.inputs[0] = Variable::varnode(0, 16, 12);
  vec_bad_mul.inputs[1] = Variable::varnode(0, 32, 12);
  invalid(vec_bad_mul);
  Instruction vec_too_small = vec;
  vec_too_small.op = Op::scalar_upper(32, trex::VectorScalarOp::FloatAdd);
  invalid(vec_too_small);

  // Debug string and equality include indirect targets.
  Instruction dbg = ins(OpKind::Nop, unused, unused, unused);
  dbg.indirect_targets = { v8(0), Variable::machine_address(0x55) };
  EXPECT_NE(dbg.debug_string().find("indtgts: [Varnode"), std::string::npos);
  Instruction dbg2 = dbg;
  EXPECT_TRUE(dbg == dbg2);
  dbg2.address += 1;
  EXPECT_FALSE(dbg == dbg2);
  dbg2 = dbg;
  dbg2.indirect_targets.pop_back();
  EXPECT_FALSE(dbg == dbg2);
  dbg2 = dbg;
  dbg2.output = v8(0);
  EXPECT_FALSE(dbg == dbg2);
}

TEST(IL, ProgramBuildersErrorsAndQueries)
{
  ConfigGuard guard;
  EXPECT_THROW(trex::Program::create({}), trex::InvariantError);
  EXPECT_EQ(trex::Program::create({ trex::AddressSpace{ "code", trex::Endian::Little, 4 } })
                .pointer_size,
            (size_t)4);
  EXPECT_THROW(trex::Program::create({ trex::AddressSpace{ "code", trex::Endian::Little, 8 },
                                       trex::AddressSpace{ "data", trex::Endian::Little, 8 } }),
               trex::InvariantError);
  EXPECT_THROW(trex::Program::create({ trex::AddressSpace{ "ram", trex::Endian::Little, 8 },
                                       trex::AddressSpace{ "RAM", trex::Endian::Big, 8 } }),
               trex::InvariantError);
  trex::Program p = trex::Program::create({ trex::AddressSpace{ "ram", trex::Endian::Little, 8 },
                                            trex::AddressSpace{ "code", trex::Endian::Little, 4 } });
  EXPECT_EQ(p.pointer_size, (size_t)8);
  EXPECT_THROW(p.end_function(), trex::InvariantError);
  p.begin_function("f", { v8(100) }, 0x1000);
  EXPECT_THROW(p.begin_function("g", {}, 0x2000), trex::InvariantError);
  EXPECT_THROW(p.add_one_machine_instruction({}), trex::InvariantError);

  const Instruction unused_nop = ins(OpKind::Nop, Variable::unused(), Variable::unused(),
                                     Variable::unused());
  p.add_one_machine_instruction({ unused_nop });
  EXPECT_THROW(p.add_one_machine_instruction({ unused_nop, unused_nop }), trex::InvariantError);
  EXPECT_THROW(p.add_one_machine_instruction({ unused_nop }), trex::InvariantError);
  Instruction bad_addr = unused_nop;
  bad_addr.address = 0x1001;
  Instruction bad_addr2 = unused_nop;
  bad_addr2.address = 0x1002;
  EXPECT_THROW(p.add_one_machine_instruction({ bad_addr, bad_addr2 }), trex::InvariantError);

  // IL addresses are rejected in program operands.
  trex::Program q = trex::Program::create({ trex::AddressSpace{ "ram", trex::Endian::Little, 8 } });
  q.begin_function("q", {}, 0x3000);
  Instruction ila_in = unused_nop;
  ila_in.address = 0x3000;
  ila_in.inputs[0] = Variable::iladdress(0);
  EXPECT_THROW(q.add_one_machine_instruction({ ila_in }), trex::InvariantError);
  Instruction ila_out = unused_nop;
  ila_out.address = 0x3000;
  ila_out.output = Variable::iladdress(1);
  EXPECT_THROW(q.add_one_machine_instruction({ ila_out }), trex::InvariantError);

  Instruction second = unused_nop;
  second.address = 0x1010;
  p.add_one_machine_instruction({ second });
  p.end_function();

  EXPECT_EQ(p.get_il_addrs_for_machine_addr(0x1000)->first, (size_t)1);
  EXPECT_EQ(p.get_il_addrs_for_machine_addr(0x1000)->second, (size_t)1);
  EXPECT_EQ(p.get_il_addrs_for_machine_addr(0xdead), std::nullopt);
  EXPECT_EQ(p.get_successor_instruction_addresses_for(0), std::vector<size_t>{ 1 });
  EXPECT_EQ(p.get_successor_instruction_addresses_for(1), std::vector<size_t>{ 2 });
  EXPECT_EQ(p.get_successor_instruction_addresses_for(2), std::vector<size_t>{ 3 });
  EXPECT_TRUE(p.get_successor_instruction_addresses_for(3).empty());
  EXPECT_EQ(p.function_index_for_il_ip(1), (size_t)0);
  EXPECT_EQ(p.function_start_il_ip_for_il_ip(1), (size_t)0);
  EXPECT_THROW(p.function_index_for_il_ip(999), trex::InvariantError);

  EXPECT_TRUE(p.get_unaffected_variables_for_call_to(Variable::machine_address(0x1000), 1)
                  .count(v8(100)));
  EXPECT_TRUE(p.get_unaffected_variables_for_call_to(Variable::machine_address(0x9999), 1)
                  .count(v8(100)));
  trex::config().calling_convention_match_caller_if_unknown_for_callee = false;
  EXPECT_TRUE(p.get_unaffected_variables_for_call_to(Variable::machine_address(0x9999), 1)
                  .empty());
  EXPECT_THROW(p.get_unaffected_variables_for_call_to(v8(8), 1), trex::InvariantError);

  trex::config().calling_convention_match_caller_if_unknown_for_callee = true;
  trex::config().stack_pointer_patch_after_call_fallthrough = true;
  p.add_aux_data_for_stack_pointer_fixups(v8(200), 0x9999);
  p.add_aux_data_for_stack_pointer_fixups(v8(200), 0x8888);
  EXPECT_TRUE(p.get_unaffected_variables_for_call_to(Variable::machine_address(0x9999), 1)
                  .count(v8(200)));
  EXPECT_THROW(p.add_aux_data_for_stack_pointer_fixups(v8(208), 0x7777),
               trex::InvariantError);
  trex::config().stack_pointer_patch_after_call_fallthrough = false;
  EXPECT_THROW(p.add_aux_data_for_stack_pointer_fixups(v8(200), 0x7777),
               trex::InvariantError);

  p.add_comment_to_machine_address(0x1000, "first");
  p.add_comment_to_machine_address(0x1000, "second");
  EXPECT_EQ(p.machine_insn_comments[0x1000], std::string("first; second"));
}

TEST(IL, ProgramSuccessorKindsAndMachineAddressMapping)
{
  trex::Program p =
      trex::Program::create({ trex::AddressSpace{ "ram", trex::Endian::Little, 8 } });
  p.address_mapping[0x1000] = { 5, 1 };
  auto push = [&](OpKind kind, Variable in0, std::vector<Variable> indirect = {}) {
    Instruction i = ins(kind, Variable::unused(), in0, Variable::unused());
    i.indirect_targets = std::move(indirect);
    p.instructions.push_back(std::move(i));
  };
  push(OpKind::Branch, Variable::machine_address(0x1000));            // 0
  push(OpKind::Branch, Variable::machine_address(0xdead));            // 1
  push(OpKind::CallWithFallthrough, v8(0));                           // 2
  push(OpKind::CallWithFallthroughIndirect, v8(0));                   // 3
  push(OpKind::CallWithNoFallthrough, Variable::machine_address(0x1000)); // 4
  push(OpKind::CallWithNoFallthroughIndirect, v8(0));                 // 5
  push(OpKind::Return, v8(0));                                        // 6
  push(OpKind::BranchIndOffset, v8(0),
       { Variable::machine_address(0x1000), Variable::machine_address(0xdead) }); // 7
  push(OpKind::Cbranch, Variable::machine_address(0x1000));           // 8
  push(OpKind::Cbranch, Variable::iladdress(2));                      // 9
  push(OpKind::Cbranch, Variable::machine_address(0xdead));           // 10
  push(OpKind::FunctionStart, Variable::iloffset(2));                 // 11 -> 13
  push(OpKind::FunctionStart, Variable::iladdress(14));               // 12 -> 14
  push(OpKind::FunctionStart, Variable::machine_address(0x1000));     // 13 -> 5
  push(OpKind::FunctionStart, Variable::unused());                    // 14 -> throws
  push(OpKind::Branch, Variable::iloffset(-100));                     // 15 -> throws
  push(OpKind::ProcessorException, Variable::unused());               // 16
  push(OpKind::FunctionEnd, Variable::unused());                      // 17
  push(OpKind::Copy, v8(0));                                          // 18 -> 19
  push(OpKind::Nop, Variable::unused());                              // 19

  EXPECT_EQ(p.get_successor_instruction_addresses_for(0), std::vector<size_t>{ 5 });
  EXPECT_TRUE(p.get_successor_instruction_addresses_for(1).empty());
  EXPECT_EQ(p.get_successor_instruction_addresses_for(2), std::vector<size_t>{ 3 });
  EXPECT_EQ(p.get_successor_instruction_addresses_for(3), std::vector<size_t>{ 4 });
  EXPECT_TRUE(p.get_successor_instruction_addresses_for(4).empty());
  EXPECT_TRUE(p.get_successor_instruction_addresses_for(5).empty());
  EXPECT_TRUE(p.get_successor_instruction_addresses_for(6).empty());
  EXPECT_EQ(p.get_successor_instruction_addresses_for(7), std::vector<size_t>{ 5 });
  EXPECT_EQ(p.get_successor_instruction_addresses_for(8), (std::vector<size_t>{ 9, 5 }));
  EXPECT_EQ(p.get_successor_instruction_addresses_for(9), (std::vector<size_t>{ 10, 2 }));
  EXPECT_EQ(p.get_successor_instruction_addresses_for(10), std::vector<size_t>{ 11 });
  EXPECT_EQ(p.get_successor_instruction_addresses_for(11), std::vector<size_t>{ 13 });
  EXPECT_EQ(p.get_successor_instruction_addresses_for(12), std::vector<size_t>{ 14 });
  EXPECT_EQ(p.get_successor_instruction_addresses_for(13), std::vector<size_t>{ 5 });
  EXPECT_THROW(p.get_successor_instruction_addresses_for(14), trex::InvariantError);
  EXPECT_THROW(p.get_successor_instruction_addresses_for(15), trex::InvariantError);
  EXPECT_TRUE(p.get_successor_instruction_addresses_for(16).empty());
  EXPECT_TRUE(p.get_successor_instruction_addresses_for(17).empty());
  EXPECT_EQ(p.get_successor_instruction_addresses_for(18), std::vector<size_t>{ 19 });
  EXPECT_TRUE(p.get_successor_instruction_addresses_for(19).empty());

  // MachineAddress->IL conversion only rewrites mapped machine addresses.
  EXPECT_EQ(Variable::machine_address(0x1000).machine_addr_to_il_if_possible(p).kind,
            VarKind::ILAddress);
  EXPECT_EQ(Variable::machine_address(0xdead).machine_addr_to_il_if_possible(p).kind,
            VarKind::MachineAddress);
  EXPECT_EQ(v8(1).machine_addr_to_il_if_possible(p).kind, VarKind::Varnode);
  (void)0;
}
