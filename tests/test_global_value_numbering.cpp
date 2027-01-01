// Unit tests for global value numbering: op classification and congruence merging.

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

#include <trex/global_value_numbering.hpp>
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

  void finish() { prog_.end_function(); }

  std::shared_ptr<trex::Program> shared()
  {
    return std::make_shared<trex::Program>(std::move(prog_));
  }

private:
  trex::Program prog_;
  uint64_t next_address_ = 0x1000;
};

bool any_set_contains(const std::vector<trex::unordered::UnorderedSet<trex::ssa::Variable>> &sets,
                      const trex::ssa::Variable &a, const trex::ssa::Variable &b)
{
  for ( const auto &s : sets )
    if ( s.contains(a) && s.contains(b) )
      return true;
  return false;
}

} // namespace

TEST(GlobalValueNumbering, ClassifiesEveryOpKind)
{
  bool saw_no_output = false;
  bool saw_copy = false;
  bool saw_commutative = false;
  bool saw_non_commutative = false;
  bool saw_must_not_merge = false;

  for ( int i = 0; i <= static_cast<int>(OpKind::UnderspecifiedNoOutput); ++i )
  {
    const trex::OpSummary summary = trex::op_summary_of(trex::Op(static_cast<OpKind>(i)));
    const int v = static_cast<int>(summary);
    ASSERT_GE(v, static_cast<int>(trex::OpSummary::HasNoOutput));
    ASSERT_LE(v, static_cast<int>(trex::OpSummary::MergeResultSingleArgument));

    // The categories are a partition: every classification is one of the seven.
    saw_no_output = saw_no_output || summary == trex::OpSummary::HasNoOutput;
    saw_copy = saw_copy || summary == trex::OpSummary::MergeCopy;
    saw_commutative = saw_commutative || summary == trex::OpSummary::MergeResultWithCommutativity;
    saw_non_commutative =
        saw_non_commutative || summary == trex::OpSummary::MergeResultButNoCommutativity;
    saw_must_not_merge = saw_must_not_merge || summary == trex::OpSummary::MustNotMerge;
  }
  EXPECT_TRUE(saw_no_output);
  EXPECT_TRUE(saw_copy);
  EXPECT_TRUE(saw_commutative);
  EXPECT_TRUE(saw_non_commutative);
  EXPECT_TRUE(saw_must_not_merge);
}

TEST(GlobalValueNumbering, MergesCopiesAndCommutativeOperations)
{
  ProgramBuilder b;
  // Copy a value into two different varnodes; both copies merge with the source.
  const std::size_t copy_src_pc =
      b.add(OpKind::Copy, Variable::varnode(0, 0, 8), Variable::varnode(0, 100, 8),
            Variable::unused());
  const std::size_t copy_a =
      b.add(OpKind::Copy, Variable::varnode(0, 8, 8), Variable::varnode(0, 100, 8),
            Variable::unused());
  // IntAdd with swapped operands: commutative -> same value class.
  const std::size_t add_a =
      b.add(OpKind::IntAdd, Variable::varnode(0, 16, 8), Variable::varnode(0, 200, 8),
            Variable::varnode(0, 208, 8));
  const std::size_t add_b =
      b.add(OpKind::IntAdd, Variable::varnode(0, 24, 8), Variable::varnode(0, 208, 8),
            Variable::varnode(0, 200, 8));
  // IntSub with swapped operands: not commutative -> different classes.
  const std::size_t sub_a =
      b.add(OpKind::IntSub, Variable::varnode(0, 32, 8), Variable::varnode(0, 200, 8),
            Variable::varnode(0, 208, 8));
  const std::size_t sub_b =
      b.add(OpKind::IntSub, Variable::varnode(0, 40, 8), Variable::varnode(0, 208, 8),
            Variable::varnode(0, 200, 8));
  // FloatAdd is not merged now.
  const std::size_t flt_a =
      b.add(OpKind::FloatAdd, Variable::varnode(0, 48, 8), Variable::varnode(0, 200, 8),
            Variable::varnode(0, 208, 8));
  const std::size_t flt_b =
      b.add(OpKind::FloatAdd, Variable::varnode(0, 56, 8), Variable::varnode(0, 200, 8),
            Variable::varnode(0, 208, 8));
  // Load is never merged.
  const std::size_t load_a =
      b.add(OpKind::Load, Variable::varnode(0, 64, 8), Variable::deref_varnode(0, 8, 0, 0),
            Variable::unused());
  const std::size_t load_b =
      b.add(OpKind::Load, Variable::varnode(0, 72, 8), Variable::deref_varnode(0, 8, 0, 0),
            Variable::unused());
  b.finish();

  const auto program = b.shared();
  auto ssa = std::make_shared<const trex::ssa::SSA>(trex::ssa::SSA::compute_from(program));
  const trex::GlobalValueNumbering gvn = trex::GlobalValueNumbering::analyze_from(ssa);
  const auto sets = gvn.congruent_sets_iter();
  EXPECT_EQ(sets.size(), gvn.congruent.size());

  const trex::ssa::Variable copy_src_var = ssa->get_output_variable(copy_src_pc);
  const trex::ssa::Variable copy_a_var = ssa->get_output_variable(copy_a);
  EXPECT_TRUE(any_set_contains(sets, copy_src_var, copy_a_var));

  const trex::ssa::Variable add_a_var = ssa->get_output_variable(add_a);
  const trex::ssa::Variable add_b_var = ssa->get_output_variable(add_b);
  EXPECT_TRUE(any_set_contains(sets, add_a_var, add_b_var));

  const trex::ssa::Variable sub_a_var = ssa->get_output_variable(sub_a);
  const trex::ssa::Variable sub_b_var = ssa->get_output_variable(sub_b);
  EXPECT_FALSE(any_set_contains(sets, sub_a_var, sub_b_var));

  const trex::ssa::Variable flt_a_var = ssa->get_output_variable(flt_a);
  const trex::ssa::Variable flt_b_var = ssa->get_output_variable(flt_b);
  EXPECT_FALSE(any_set_contains(sets, flt_a_var, flt_b_var));

  const trex::ssa::Variable load_a_var = ssa->get_output_variable(load_a);
  const trex::ssa::Variable load_b_var = ssa->get_output_variable(load_b);
  EXPECT_FALSE(any_set_contains(sets, load_a_var, load_b_var));
}
