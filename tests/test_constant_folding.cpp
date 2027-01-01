// Unit tests for on-demand constant folding (`ConstFolded`).

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>

#include <trex/constant_folding.hpp>
#include <trex/error.hpp>
#include <trex/il.hpp>
#include <trex/ssa.hpp>

namespace {

using trex::OpKind;
using trex::Variable;

class ProgramBuilder
{
public:
  ProgramBuilder()
    : prog_(trex::Program::create({ trex::AddressSpace{ "ram", trex::Endian::Little, 8 } }))
  {
    prog_.begin_function("f", {}, 0x1000);
  }

  std::size_t add(OpKind kind, Variable out, Variable in0, Variable in1)
  {
    trex::Instruction ins;
    ins.address = next_address_;
    next_address_ += 0x10;
    ins.op = trex::Op(kind);
    ins.output = out;
    ins.inputs[0] = in0;
    ins.inputs[1] = in1;
    const std::size_t pc = prog_.instructions.size();
    prog_.add_one_machine_instruction({ ins });
    return pc;
  }

  std::size_t finish()
  {
    const std::size_t fn_end = prog_.instructions.size();
    prog_.end_function();
    return fn_end;
  }

  std::shared_ptr<trex::Program> shared()
  {
    return std::make_shared<trex::Program>(std::move(prog_));
  }

private:
  trex::Program prog_;
  uint64_t next_address_ = 0x1000;
};

} // namespace

TEST(ConstantFolding, FoldsArithmeticAndBitwiseOperations)
{
  ProgramBuilder b;
  const std::size_t copy_pc =
      b.add(OpKind::Copy, Variable::varnode(0, 0, 8), Variable::constant(42, 8), Variable::unused());
  const std::size_t add_pc = b.add(OpKind::IntAdd, Variable::varnode(0, 16, 8),
                                   Variable::constant(5, 8), Variable::constant(7, 8));
  const std::size_t sub_pc = b.add(OpKind::IntSub, Variable::varnode(0, 24, 8),
                                   Variable::constant(10, 8), Variable::constant(3, 8));
  const std::size_t mult_pc = b.add(OpKind::IntMult, Variable::varnode(0, 32, 8),
                                    Variable::constant(6, 8), Variable::constant(7, 8));
  const std::size_t div_pc = b.add(OpKind::IntUDiv, Variable::varnode(0, 40, 8),
                                   Variable::constant(44, 8), Variable::constant(4, 8));
  const std::size_t and_pc = b.add(OpKind::IntAnd, Variable::varnode(0, 48, 8),
                                   Variable::constant(0xF0, 8), Variable::constant(0x3C, 8));
  const std::size_t or_pc = b.add(OpKind::IntOr, Variable::varnode(0, 56, 8),
                                  Variable::constant(0xF0, 8), Variable::constant(0x0F, 8));
  const std::size_t zext_pc = b.add(OpKind::IntZext, Variable::varnode(0, 64, 8),
                                    Variable::constant(5, 4), Variable::unused());
  const std::size_t shl_pc = b.add(OpKind::IntLeftShift, Variable::varnode(0, 72, 8),
                                   Variable::constant(1, 8), Variable::constant(5, 8));
  const std::size_t fn_end = b.finish();
  const auto program = b.shared();
  auto ssa = std::make_shared<const trex::ssa::SSA>(trex::ssa::SSA::compute_from(program));
  auto folded = trex::ConstFolded::from_ssa(ssa);

  EXPECT_EQ(folded->output_at(copy_pc), std::optional<uint64_t>(42));
  EXPECT_EQ(folded->output_at(add_pc), std::optional<uint64_t>(12));
  EXPECT_EQ(folded->output_at(sub_pc), std::optional<uint64_t>(7));
  EXPECT_EQ(folded->output_at(mult_pc), std::optional<uint64_t>(42));
  EXPECT_EQ(folded->output_at(div_pc), std::optional<uint64_t>(11));
  EXPECT_EQ(folded->output_at(and_pc), std::optional<uint64_t>(0x30));
  EXPECT_EQ(folded->output_at(or_pc), std::optional<uint64_t>(0xFF));
  EXPECT_EQ(folded->output_at(zext_pc), std::optional<uint64_t>(5));
  EXPECT_EQ(folded->output_at(shl_pc), std::optional<uint64_t>(32));

  EXPECT_EQ(folded->input_at(copy_pc, 0), std::optional<uint64_t>(42));
  EXPECT_FALSE(folded->output_at(0).has_value());       // FunctionStart
  EXPECT_FALSE(folded->output_at(fn_end).has_value());  // FunctionEnd
}

TEST(ConstantFolding, FoldsSignExtensionsAndSubPieces)
{
  ProgramBuilder b;
  const std::size_t sext1_pc = b.add(OpKind::IntSext, Variable::varnode(0, 0, 2),
                                     Variable::constant(0xFF, 1), Variable::unused());
  const std::size_t sext2_pc = b.add(OpKind::IntSext, Variable::varnode(0, 8, 4),
                                     Variable::constant(0x8000, 2), Variable::unused());
  const std::size_t sext4_pc = b.add(OpKind::IntSext, Variable::varnode(0, 16, 8),
                                     Variable::constant(0x80000000ULL, 4), Variable::unused());
  const std::size_t sext8_pc = b.add(OpKind::IntSext, Variable::varnode(0, 24, 16),
                                     Variable::constant(0x1234, 8), Variable::unused());
  const std::size_t sub1_pc = b.add(OpKind::SubPiece, Variable::varnode(0, 40, 1),
                                    Variable::constant(0x1234, 8), Variable::constant(8, 8));
  const std::size_t sub2_pc = b.add(OpKind::SubPiece, Variable::varnode(0, 48, 2),
                                    Variable::constant(0x123456, 8), Variable::constant(8, 8));
  const std::size_t sub4_pc = b.add(OpKind::SubPiece, Variable::varnode(0, 56, 4),
                                    Variable::constant(0x123456789AULL, 8),
                                    Variable::constant(8, 8));
  const std::size_t sub8_pc = b.add(OpKind::SubPiece, Variable::varnode(0, 64, 8),
                                    Variable::constant(0x1122334455667788ULL, 16),
                                    Variable::constant(8, 8));
  b.finish();
  const auto program = b.shared();
  auto ssa = std::make_shared<const trex::ssa::SSA>(trex::ssa::SSA::compute_from(program));
  auto folded = trex::ConstFolded::from_ssa(ssa);

  EXPECT_EQ(folded->output_at(sext1_pc),
            std::optional<uint64_t>(static_cast<uint64_t>(static_cast<int8_t>(0xFF))));
  EXPECT_EQ(folded->output_at(sext2_pc),
            std::optional<uint64_t>(static_cast<uint64_t>(static_cast<int16_t>(0x8000))));
  EXPECT_EQ(folded->output_at(sext4_pc),
            std::optional<uint64_t>(static_cast<uint64_t>(static_cast<int32_t>(0x80000000U))));
  EXPECT_EQ(folded->output_at(sext8_pc), std::optional<uint64_t>(0x1234));
  EXPECT_EQ(folded->output_at(sub1_pc), std::optional<uint64_t>(0x12));
  EXPECT_EQ(folded->output_at(sub2_pc), std::optional<uint64_t>(0x1234));
  EXPECT_EQ(folded->output_at(sub4_pc), std::optional<uint64_t>(0x12345678));
  EXPECT_EQ(folded->output_at(sub8_pc), std::optional<uint64_t>(0x0011223344556677ULL));
}

TEST(ConstantFolding, RejectsUnexpectedSignExtensionAndSubPieceSizes)
{
  ProgramBuilder b;
  const std::size_t sext3_pc = b.add(OpKind::IntSext, Variable::varnode(0, 0, 4),
                                     Variable::constant(1, 3), Variable::unused());
  const std::size_t sub3_pc = b.add(OpKind::SubPiece, Variable::varnode(0, 8, 3),
                                    Variable::constant(0x1234, 8), Variable::constant(0, 8));
  b.finish();
  const auto program = b.shared();
  auto ssa = std::make_shared<const trex::ssa::SSA>(trex::ssa::SSA::compute_from(program));
  auto folded = trex::ConstFolded::from_ssa(ssa);

  EXPECT_THROW(folded->output_at(sext3_pc), trex::InvariantError);
  EXPECT_THROW(folded->output_at(sub3_pc), trex::InvariantError);
}

TEST(ConstantFolding, FollowsVarnodeDefinitionsAndMemoisesDynamicValues)
{
  ProgramBuilder b;
  const std::size_t copy_pc =
      b.add(OpKind::Copy, Variable::varnode(0, 0, 8), Variable::constant(42, 8), Variable::unused());
  const std::size_t use_copy_pc = b.add(OpKind::Copy, Variable::varnode(0, 16, 8),
                                        Variable::varnode(0, 0, 8), Variable::unused());
  const std::size_t load_pc = b.add(OpKind::Load, Variable::varnode(0, 32, 8),
                                    Variable::deref_varnode(0, 8, 0, 0), Variable::unused());
  const std::size_t use_load_pc = b.add(OpKind::Copy, Variable::varnode(0, 48, 8),
                                        Variable::varnode(0, 32, 8), Variable::unused());
  const std::size_t store_pc =
      b.add(OpKind::Store, Variable::unused(), Variable::deref_varnode(0, 8, 0, 0),
            Variable::constant(7, 8));
  const std::size_t nop_pc =
      b.add(OpKind::Nop, Variable::unused(), Variable::unused(), Variable::unused());
  const std::size_t fn_end = b.finish();
  const auto program = b.shared();
  auto ssa = std::make_shared<const trex::ssa::SSA>(trex::ssa::SSA::compute_from(program));
  auto folded = trex::ConstFolded::from_ssa(ssa);

  EXPECT_EQ(folded->output_at(use_copy_pc), std::optional<uint64_t>(42));
  EXPECT_EQ(folded->input_at(use_copy_pc, 0), std::optional<uint64_t>(42));
  EXPECT_EQ(folded->input_at(copy_pc, 0), std::optional<uint64_t>(42));

  EXPECT_FALSE(folded->output_at(load_pc).has_value());
  EXPECT_FALSE(folded->output_at(load_pc).has_value());
  EXPECT_FALSE(folded->output_at(use_load_pc).has_value());
  // The dynamic memo is reused on the second query.
  EXPECT_FALSE(folded->output_at(use_load_pc).has_value());
  EXPECT_FALSE(folded->output_at(store_pc).has_value());
  EXPECT_FALSE(folded->output_at(nop_pc).has_value());

  // A non-constant / non-varnode input is rejected.
  EXPECT_THROW(folded->input_at(fn_end, 0), trex::InvariantError);
}
