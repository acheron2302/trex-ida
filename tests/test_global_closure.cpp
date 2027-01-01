// Unit tests for the opt-in global layout closure (src/analysis/global_closure.cpp).
//
// The program is the same two-function lifted text used by tests/test_interproc.cpp: the caller
// has one argument and the callee one parameter, so a single REF edge links them. The tests give
// each side a disjoint partial field layout and assert that the closure (or the layout-aware
// propagation) keeps both offsets.

#include <optional>
#include <string>
#include <vector>

#include <analysis/global_closure.hpp>
#include <analysis/interproc.hpp>
#include <trex/il.hpp>
#include <trex/lifted_frontend.hpp>
#include <trex/pipeline.hpp>
#include <trex/starts_at_analysis.hpp>
#include <trex/structural.hpp>

#include <gtest/gtest.h>

namespace {

using trex::Variable;

const char *kLifted =
"PROGRAM\n\
name global-closure-test\n\
big_endian false\n\
\n\
ADDRESS_SPACES\n\
        0 ram 8\n\
\n\
PCODE_LISTING\n\
        00100000 caller\n\
                Unaffected:\n\
                00100000 (register, 0x80, 8) COPY (const, 0x0, 8)\n\
                00100000  ---  CALLWITHFALLTHROUGH (ram, 0x100010, 8)\n\
\n\
        00100010 callee\n\
                Unaffected:\n\
                00100010 (register, 0xb0, 8) COPY (const, 0x0, 8)\n";

std::shared_ptr<trex::Program> make_program()
{
  return trex::lift_program_from_lifted_text(kLifted);
}

size_t register_space(const trex::Program &program)
{
  for ( size_t i = 0; i < program.address_spaces.size(); ++i )
  {
    if ( program.address_spaces[i].name == "register" )
      return i;
  }
  return 0;
}

std::optional<trex::Index> type_of(const trex::StructuralTypes &types, size_t func,
                                   const trex::Variable &var)
{
  if ( types.ssa == nullptr )
    return std::nullopt;
  std::optional<std::vector<trex::ssa::Variable>> matching
    = types.ssa->get_first_matching_variables_for(var, func);
  if ( !matching.has_value() || matching->empty() )
    return std::nullopt;
  return types.get_type_index((*matching)[0]);
}

/// Give the two linked values disjoint partial layouts at offsets 8 and 16.
void add_partial_layouts(trex::StructuralTypes &types,
                         trex::Index caller_idx,
                         trex::Index callee_idx)
{
  trex::Index field_a = types.types.insert(trex::StructuralType{});
  trex::Index field_b = types.types.insert(trex::StructuralType{});
  types.types.get_mut(field_a).upper_bound_size = 4;
  types.types.get_mut(field_b).upper_bound_size = 4;
  types.types.get_mut(caller_idx).upper_bound_size = 4;
  types.types.get_mut(callee_idx).upper_bound_size = 4;
  types.types.get_mut(caller_idx).colocated_struct_fields[8] = field_a;
  types.types.get_mut(callee_idx).colocated_struct_fields[16] = field_b;
}

} // namespace

TEST(GlobalClosure, global_closure_merges_partial_layouts)
{
  std::shared_ptr<trex::Program> program = make_program();
  trex::StructuralTypes types = trex::infer_structural_types(program);
  const size_t reg = register_space(*program);
  const Variable caller_arg = Variable::varnode(reg, 0x80, 8);
  const Variable callee_param = Variable::varnode(reg, 0xb0, 8);

  std::optional<trex::Index> caller_idx = type_of(types, 0, caller_arg);
  std::optional<trex::Index> callee_idx = type_of(types, 1, callee_param);
  ASSERT_TRUE(caller_idx.has_value());
  ASSERT_TRUE(callee_idx.has_value());
  ASSERT_TRUE(!types.are_equal_at_indexes(*caller_idx, *callee_idx));
  add_partial_layouts(types, *caller_idx, *callee_idx);

  trex::interproc::FunctionInterface callee;
  callee.func = 1;
  callee.params.push_back(callee_param);

  trex::interproc::CallSite site;
  site.caller = 0;
  site.callee_ea = 0x100010;
  site.callee_func = 1;
  site.args.push_back(caller_arg);

  trex::CoLocated colocated;
  trex::interproc::ClosureStats stats;
  trex::interproc::run_global_closure(types, { callee }, { site }, colocated,
                                      /*pointer_size=*/8, /*aggregate_sites=*/false, stats);

  ASSERT_EQ(stats.ref_edges, (size_t)1);
  ASSERT_TRUE(stats.merges >= 1);
  std::optional<trex::Index> after_a = type_of(types, 0, caller_arg);
  std::optional<trex::Index> after_b = type_of(types, 1, callee_param);
  ASSERT_TRUE(after_a.has_value());
  ASSERT_TRUE(after_b.has_value());
  ASSERT_TRUE(types.are_equal_at_indexes(*after_a, *after_b));
  const trex::StructuralType *joined = types.get_type_from_index(*after_a);
  ASSERT_TRUE(joined != nullptr);
  ASSERT_TRUE(joined->colocated_struct_fields.contains(8));
  ASSERT_TRUE(joined->colocated_struct_fields.contains(16));
}

TEST(GlobalClosure, global_closure_keeps_unlinked_layouts_separate)
{
  std::shared_ptr<trex::Program> program = make_program();
  trex::StructuralTypes types = trex::infer_structural_types(program);
  const size_t reg = register_space(*program);
  const Variable caller_arg = Variable::varnode(reg, 0x80, 8);
  const Variable callee_param = Variable::varnode(reg, 0xb0, 8);

  std::optional<trex::Index> caller_idx = type_of(types, 0, caller_arg);
  std::optional<trex::Index> callee_idx = type_of(types, 1, callee_param);
  ASSERT_TRUE(caller_idx.has_value());
  ASSERT_TRUE(callee_idx.has_value());
  add_partial_layouts(types, *caller_idx, *callee_idx);

  trex::CoLocated colocated;
  trex::interproc::ClosureStats stats;
  trex::interproc::run_global_closure(types, {}, {}, colocated,
                                      /*pointer_size=*/8, /*aggregate_sites=*/false, stats);

  ASSERT_EQ(stats.ref_edges, (size_t)0);
  ASSERT_EQ(stats.classes, (size_t)0);
  std::optional<trex::Index> after_a = type_of(types, 0, caller_arg);
  std::optional<trex::Index> after_b = type_of(types, 1, callee_param);
  ASSERT_TRUE(after_a.has_value());
  ASSERT_TRUE(after_b.has_value());
  ASSERT_TRUE(!types.are_equal_at_indexes(*after_a, *after_b));
}
