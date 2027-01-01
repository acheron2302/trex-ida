// Unit tests for inter-procedural type propagation (src/analysis/interproc.cpp).
//
// The tests build a two-function program from lifted text (the same format the reference frontend
// parses), then drive `trex::interproc::propagate` with hand-written call sites and interfaces: the
// module only needs variable identities, so the IL has to be real enough for the analysis to
// constrain the variables, nothing more.

#include <optional>
#include <string>
#include <vector>

#include <analysis/interproc.hpp>
#include <trex/aggregate_types.hpp>
#include <trex/il.hpp>
#include <trex/lifted_frontend.hpp>
#include <trex/pipeline.hpp>
#include <trex/starts_at_analysis.hpp>
#include <trex/structural.hpp>

#include <gtest/gtest.h>

namespace {

using trex::Variable;

/// `caller` writes two registers (one from a constant, one by loading through the other) and calls
/// `callee`, which loads through a third register. The three registers therefore start out with
/// different types: an 8-byte integer, a pointer to 4 bytes, and another pointer.
const char *kLifted =
"PROGRAM\n\
name interproc-test\n\
big_endian false\n\
\n\
ADDRESS_SPACES\n\
        0 ram 8\n\
\n\
PCODE_LISTING\n\
        00100000 caller\n\
                Unaffected:\n\
                00100000 (register, 0x80, 8) COPY (const, 0x0, 8)\n\
                00100000 (register, 0x90, 8) LOAD (const, 0x0, 4) , (register, 0x80, 8)\n\
                00100000  ---  CALLWITHFALLTHROUGH (ram, 0x100010, 8)\n\
\n\
        00100010 callee\n\
                Unaffected:\n\
                00100010 (register, 0xb0, 8) LOAD (const, 0x0, 4) , (register, 0x80, 8)\n";

std::shared_ptr<trex::Program> make_program()
{
  return trex::lift_program_from_lifted_text(kLifted);
}

/// The address-space id the lifted text uses for registers.
size_t register_space(const trex::Program &program)
{
  for ( size_t i = 0; i < program.address_spaces.size(); ++i )
  {
    if ( program.address_spaces[i].name == "register" )
      return i;
  }
  return 0;
}

/// The type index of an IL variable in a solved program, or nullopt when it has none.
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

} // namespace

// Two functions, one call site: the caller's argument and the callee's parameter must end up with
// one type, and they must not have one before the propagation (otherwise the test proves nothing).
TEST(Interproc, interproc_links_caller_and_callee)
{
  std::shared_ptr<trex::Program> program = make_program();
  trex::StructuralTypes types = trex::infer_structural_types(program);
  const size_t reg = register_space(*program);
  const Variable caller_arg = Variable::varnode(reg, 0x80, 8);
  const Variable callee_param = Variable::varnode(reg, 0xb0, 8);

  std::optional<trex::Index> before_a = type_of(types, 0, caller_arg);
  std::optional<trex::Index> before_b = type_of(types, 1, callee_param);
  ASSERT_TRUE(before_a.has_value());
  ASSERT_TRUE(before_b.has_value());
  ASSERT_TRUE(!types.are_equal_at_indexes(*before_a, *before_b));

  std::vector<trex::interproc::FunctionInterface> interfaces;
  trex::interproc::FunctionInterface callee;
  callee.func = 1;
  callee.params.push_back(callee_param);
  interfaces.push_back(callee);

  std::vector<trex::interproc::CallSite> sites;
  trex::interproc::CallSite site;
  site.caller = 0;
  site.callee_ea = 0x100010;
  site.callee_func = 1;
  site.args.push_back(caller_arg);
  sites.push_back(site);

  trex::StructuralTypes merged = types.deep_clone();
  trex::interproc::Stats stats;
  trex::interproc::propagate(merged, interfaces, sites, /*aggregate_sites=*/false,
                             /*layout_aware=*/false, stats);
  ASSERT_EQ(stats.sites, (size_t)1);
  ASSERT_EQ(stats.param_binds, (size_t)1);

  std::optional<trex::Index> after_a = type_of(merged, 0, caller_arg);
  std::optional<trex::Index> after_b = type_of(merged, 1, callee_param);
  ASSERT_TRUE(after_a.has_value());
  ASSERT_TRUE(after_b.has_value());
  ASSERT_TRUE(merged.are_equal_at_indexes(*after_a, *after_b));
}

// An empty site list must take exactly the plain pipeline's path: the driver repeats the phase
// order of `run_trex_pipeline`, so this is the guard against the two drifting apart.
TEST(Interproc, interproc_pipeline_matches_plain_pipeline)
{
  std::shared_ptr<trex::Program> program = make_program();
  std::optional<trex::ILVariableMap> vars = std::nullopt;

  trex::TrexPipelineResult plain = trex::run_trex_pipeline(program, vars);
  trex::interproc::Stats stats;
  trex::interproc::InterprocResult with_pass
    = trex::interproc::run_trex_pipeline_interproc(
        program, vars, {}, {}, false, /*global_closure=*/false, stats);

  ASSERT_TRUE(with_pass.propagated);
  ASSERT_EQ(plain.structural_text, with_pass.pipeline.structural_text);
  ASSERT_EQ(plain.c_like_text, with_pass.pipeline.c_like_text);
  ASSERT_EQ(plain.colocation_analysis_ran, with_pass.pipeline.colocation_analysis_ran);

  // The caller's stats and the result's copy must agree: the plugin prints the rebase
  // counters from the caller's copy, so a divergence would hide the final pass' numbers.
  ASSERT_EQ(stats.sites, with_pass.stats.sites);
  ASSERT_EQ(stats.param_binds, with_pass.stats.param_binds);
  ASSERT_EQ(stats.result_binds, with_pass.stats.result_binds);
  ASSERT_EQ(stats.site_groups, with_pass.stats.site_groups);
  ASSERT_EQ(stats.unresolved, with_pass.stats.unresolved);
  ASSERT_EQ(stats.missing_values, with_pass.stats.missing_values);
  ASSERT_EQ(stats.rebase_attempts, with_pass.stats.rebase_attempts);
  ASSERT_EQ(stats.rebase_binds, with_pass.stats.rebase_binds);
}

// Two call sites of the same callee: the values handed to it at the same argument index share one
// type when sites are aggregated (the paper's "multiple paths through a single void* produce
// precise unions"), and stay apart when the aggregation is off.
TEST(Interproc, interproc_aggregates_sites)
{
  std::shared_ptr<trex::Program> program = make_program();
  trex::StructuralTypes types = trex::infer_structural_types(program);
  const size_t reg = register_space(*program);
  const Variable first = Variable::varnode(reg, 0x80, 8);
  const Variable second = Variable::varnode(reg, 0x90, 8);

  std::optional<trex::Index> idx_first = type_of(types, 0, first);
  std::optional<trex::Index> idx_second = type_of(types, 0, second);
  ASSERT_TRUE(idx_first.has_value());
  ASSERT_TRUE(idx_second.has_value());

  std::vector<trex::interproc::CallSite> sites;
  for ( const Variable &arg : { first, second } )
  {
    trex::interproc::CallSite site;
    site.caller = 0;
    site.callee_ea = 0x100010;
    site.args.push_back(arg);
    sites.push_back(site);
  }

  {
    trex::StructuralTypes merged = types.deep_clone();
    trex::interproc::Stats stats;
    trex::interproc::propagate(merged, {}, sites, /*aggregate_sites=*/true,
                               /*layout_aware=*/false, stats);
    ASSERT_EQ(stats.site_groups, (size_t)1);
    std::optional<trex::Index> a = type_of(merged, 0, first);
    std::optional<trex::Index> b = type_of(merged, 0, second);
    ASSERT_TRUE(a.has_value());
    ASSERT_TRUE(b.has_value());
    ASSERT_TRUE(merged.are_equal_at_indexes(*a, *b));
  }

  {
    trex::StructuralTypes merged = types.deep_clone();
    trex::interproc::Stats stats;
    trex::interproc::propagate(merged, {}, sites, /*aggregate_sites=*/false,
                               /*layout_aware=*/false, stats);
    ASSERT_EQ(stats.site_groups, (size_t)0);
    std::optional<trex::Index> a = type_of(merged, 0, first);
    std::optional<trex::Index> b = type_of(merged, 0, second);
    ASSERT_TRUE(a.has_value());
    ASSERT_TRUE(b.has_value());
    ASSERT_TRUE(!merged.are_equal_at_indexes(*a, *b));
  }
}

// Layout-aware propagation must preserve both sides' partial field layouts instead of letting the
// structural join drop one set of offsets.
TEST(Interproc, interproc_merges_partial_layouts)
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

  trex::Index field_a = types.types.insert(trex::StructuralType{});
  trex::Index field_b = types.types.insert(trex::StructuralType{});
  types.types.get_mut(field_a).upper_bound_size = 4;
  types.types.get_mut(field_b).upper_bound_size = 4;
  types.types.get_mut(*caller_idx).upper_bound_size = 4;
  types.types.get_mut(*callee_idx).upper_bound_size = 4;
  types.types.get_mut(*caller_idx).colocated_struct_fields[8] = field_a;
  types.types.get_mut(*callee_idx).colocated_struct_fields[16] = field_b;

  trex::interproc::FunctionInterface callee;
  callee.func = 1;
  callee.params.push_back(callee_param);

  trex::interproc::CallSite site;
  site.caller = 0;
  site.callee_ea = 0x100010;
  site.callee_func = 1;
  site.args.push_back(caller_arg);

  trex::interproc::Stats stats;
  trex::interproc::propagate(types, { callee }, { site }, /*aggregate_sites=*/false,
                             /*layout_aware=*/true, stats);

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

// `p + 32` passed to a callee must become a field of `p`'s aggregate, not just a type on the
// temporary pointer. The callee's parameter points at a struct with a field at offset 8; the
// caller's base points at a struct with no fields. After propagation the base pointee must have
// offset 32 whose field in turn has offset 8.
TEST(Interproc, interproc_rebases_field_arguments)
{
  static const char *kRebaseLifted =
"PROGRAM\n\
name rebase-test\n\
big_endian false\n\
\n\
ADDRESS_SPACES\n\
        0 ram 8\n\
\n\
PCODE_LISTING\n\
        00100000 caller\n\
                Unaffected:\n\
                00100000 (register, 0x90, 8) LOAD (const, 0x0, 4) , (register, 0x80, 8)\n\
                00100000 (unique, 0x3000, 8) INT_ADD (register, 0x80, 8) , (const, 0x20, 8)\n\
                00100000 (register, 0x80, 8) COPY (unique, 0x3000, 8)\n\
                00100000  ---  CALLWITHFALLTHROUGH (ram, 0x100010, 8)\n\
\n\
        00100010 callee\n\
                Unaffected:\n\
                00100010 (unique, 0x4000, 8) INT_ADD (register, 0x80, 8) , (const, 0x8, 8)\n\
                00100010 (register, 0x90, 8) LOAD (const, 0x0, 4) , (unique, 0x4000, 8)\n";

  std::shared_ptr<trex::Program> program = trex::lift_program_from_lifted_text(kRebaseLifted);
  trex::StructuralTypes types = trex::infer_structural_types(program);
  {
    std::shared_ptr<trex::StructuralTypes> inferred =
      std::make_shared<trex::StructuralTypes>(types.deep_clone());
    std::shared_ptr<trex::CoLocated> colocated =
      std::make_shared<trex::CoLocated>(trex::CoLocated::analyze(inferred));
    trex::AggregateTypes aggregate = trex::AggregateTypes::analyze(colocated);
    types = aggregate.to_structural_types();
  }
  const size_t reg = register_space(*program);
  const Variable caller_arg = Variable::varnode(reg, 0x80, 8);
  const Variable callee_param = Variable::varnode(reg, 0x80, 8);

  trex::interproc::FunctionInterface callee;
  callee.func = 1;
  callee.params.push_back(callee_param);

  trex::interproc::CallSite site;
  site.caller = 0;
  site.callee_ea = 0x100010;
  site.callee_func = 1;
  site.args.push_back(caller_arg);

  trex::interproc::Stats stats;
  trex::interproc::propagate(types, { callee }, { site }, /*aggregate_sites=*/false,
                             /*layout_aware=*/true, stats);

  bool found_rebased = false;
  for ( const auto &entry : types.types.currently_alive_objects_iter() )
  {
    const trex::StructuralType &parent = entry.get();
    const auto at32 = parent.colocated_struct_fields.find(32);
    if ( at32 == parent.colocated_struct_fields.end() )
      continue;
    const trex::StructuralType *field = types.get_type_from_index(at32->second);
    if ( field != nullptr && field->colocated_struct_fields.contains(8) )
      found_rebased = true;
  }
  ASSERT_TRUE(found_rebased);
}

// An unresolved indirect call must not bind anything and must be counted.
TEST(Interproc, interproc_skips_unresolved_indirect_calls)
{
  std::shared_ptr<trex::Program> program = make_program();
  trex::StructuralTypes types = trex::infer_structural_types(program);
  const size_t reg = register_space(*program);
  const Variable arg = Variable::varnode(reg, 0x80, 8);

  trex::interproc::CallSite site;
  site.caller = 0;
  site.callee_ea = trex::interproc::kNoAddress;
  site.args.push_back(arg);

  trex::StructuralTypes merged = types.deep_clone();
  trex::interproc::Stats stats;
  trex::interproc::propagate(merged, {}, { site }, true, /*layout_aware=*/false, stats);
  ASSERT_EQ(stats.sites, (size_t)0);
  ASSERT_EQ(stats.unresolved, (size_t)1);
  ASSERT_EQ(stats.param_binds, (size_t)0);
  ASSERT_EQ(stats.result_binds, (size_t)0);
  ASSERT_EQ(stats.site_groups, (size_t)0);
}
