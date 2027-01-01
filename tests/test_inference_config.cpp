// Unit tests for the global inference configuration and its `-Z` flag mapping.

#include <gtest/gtest.h>

#include <string>
#include <vector>

#include <trex/inference_config.hpp>

namespace {

struct ConfigGuard
{
  trex::InferenceConfig saved;

  ConfigGuard() : saved(trex::config()) {}
  ~ConfigGuard() { trex::config() = saved; }
};

struct FlagCase
{
  trex::ConfigFlag flag;
  bool trex::InferenceConfig::*field;
  bool expected;
};

const std::vector<FlagCase> &flag_cases()
{
  using trex::ConfigFlag;
  using Cfg = trex::InferenceConfig;
  static const std::vector<FlagCase> cases = {
    { ConfigFlag::DisableTypeRounding, &Cfg::enable_type_rounding, false },
    { ConfigFlag::DisableSizeRestrictingCloneChop,
      &Cfg::allow_size_restriction_based_on_given_variable_size_info, false },
    { ConfigFlag::DisableComparisonOpBasedUnification,
      &Cfg::unify_types_on_comparison_ops, false },
    { ConfigFlag::DisableCarryBorrowBasedUnification,
      &Cfg::unify_types_on_carry_or_borrow_ops, false },
    { ConfigFlag::DisableAggregateTypeAnalysis, &Cfg::enable_colocation_analysis, false },
    { ConfigFlag::EnableAggregateAnalysisImpactingUpperBoundSize,
      &Cfg::allow_aggregate_analysis_to_set_upper_bound_size, true },
    { ConfigFlag::DisableSignedIntegerPreference,
      &Cfg::prefer_signed_integers_when_rounding, false },
    { ConfigFlag::EnableSignedIntegersSupportAllIntegerOperations,
      &Cfg::signed_integers_support_all_integer_ops, true },
    { ConfigFlag::DisableTypeRoundingBasedOnUpperBoundSize,
      &Cfg::allow_type_rounding_based_on_upper_bound_size, false },
    { ConfigFlag::DisableRoundingUpUndefinedNToInteger,
      &Cfg::round_up_undefined_n_to_integer, false },
    { ConfigFlag::DisableCollapseUnionOfSignedAndUnsignedInts,
      &Cfg::collapse_union_of_signed_and_unsigned_ints, false },
    { ConfigFlag::DisableOutputForSizeKnownOnlyTypes,
      &Cfg::allow_outputting_size_only_types_based_on_input, false },
    { ConfigFlag::EnableAdditionallyIncludeNextSizeNonLinearOpsForIntegers,
      &Cfg::additionally_include_next_size_nonlinear_ops_for_integers, true },
    { ConfigFlag::CloneAndJoinRatherThanDirectJoinOfPointeesDuringDelayedJoins,
      &Cfg::direct_join_pointees_rather_than_clone_and_join, false },
    { ConfigFlag::CloneAndJoinRatherThanDirectJoinOfStructFieldsDuringDelayedJoins,
      &Cfg::direct_join_struct_fields_rather_than_clone_and_join, false },
    { ConfigFlag::DumpInferenceLogDotFiles, &Cfg::dump_inference_log_dot_files, true },
    { ConfigFlag::DisableFixGhidraBranchToNextInsnAsCallWithFallthrough,
      &Cfg::fix_ghidra_branch_to_next_insn_as_call_with_fallthrough, false },
    { ConfigFlag::DisableStackPointerPatchAfterCallFallthrough,
      &Cfg::stack_pointer_patch_after_call_fallthrough, false },
    { ConfigFlag::DisableCallingConventionMatchCallerIfUnknownForCallee,
      &Cfg::calling_convention_match_caller_if_unknown_for_callee, false },
    { ConfigFlag::EnableDebugPrintILInsnsForSSA, &Cfg::debug_print_il_insns_for_ssa, true },
    { ConfigFlag::EnableDebugPrintASMInsnsForSSA, &Cfg::debug_print_asm_insns_for_ssa, true },
    { ConfigFlag::EnableShowAllSSAVariablesIfNoVarsFileProvided,
      &Cfg::show_only_fn_input_types_if_no_vars_provided, false },
  };
  return cases;
}

} // namespace

TEST(InferenceConfig, DefaultsMatchTheDocumentedConfig)
{
  const trex::InferenceConfig cfg{};
  EXPECT_TRUE(cfg.enable_type_rounding);
  EXPECT_TRUE(cfg.allow_size_restriction_based_on_given_variable_size_info);
  EXPECT_TRUE(cfg.unify_types_on_comparison_ops);
  EXPECT_TRUE(cfg.join_colocated_struct_fields_by_offset == false);
  EXPECT_EQ(cfg.type_rounding_algorithm, trex::TypeRoundingAlgorithm::UpstreamGreedy);
  EXPECT_TRUE(cfg.show_only_fn_input_types_if_no_vars_provided);
}

TEST(InferenceConfig, EachFlagTogglesItsDocumentedField)
{
  for ( const FlagCase &c : flag_cases() )
  {
    trex::InferenceConfig cfg;
    trex::apply_config_flag(cfg, c.flag);
    EXPECT_EQ(cfg.*c.field, c.expected) << "flag index "
                                        << static_cast<int>(c.flag);
  }
}

TEST(InferenceConfig, ConfigFromFlagsAppliesEveryFlag)
{
  std::vector<trex::ConfigFlag> flags;
  for ( const FlagCase &c : flag_cases() )
    flags.push_back(c.flag);

  const trex::InferenceConfig cfg = trex::config_from_flags(flags);
  for ( const FlagCase &c : flag_cases() )
    EXPECT_EQ(cfg.*c.field, c.expected)
        << "flag index " << static_cast<int>(c.flag);

  const trex::InferenceConfig empty = trex::config_from_flags({});
  EXPECT_TRUE(empty.enable_type_rounding);
  EXPECT_TRUE(empty.enable_colocation_analysis);
}

TEST(InferenceConfig, InitializeConfigUpdatesTheGlobal)
{
  ConfigGuard guard;

  trex::initialize_config(
      { trex::ConfigFlag::DisableTypeRounding, trex::ConfigFlag::DumpInferenceLogDotFiles });
  EXPECT_FALSE(trex::config().enable_type_rounding);
  EXPECT_TRUE(trex::config().dump_inference_log_dot_files);
  EXPECT_TRUE(trex::config().enable_colocation_analysis);

  trex::initialize_config({});
  EXPECT_TRUE(trex::config().enable_type_rounding);
  EXPECT_FALSE(trex::config().dump_inference_log_dot_files);
}

TEST(InferenceConfig, CliNamesRoundTripEveryFlag)
{
  for ( const FlagCase &c : flag_cases() )
  {
    const std::string name = trex::config_flag_cli_name(c.flag);
    EXPECT_FALSE(name.empty());
    EXPECT_NE(name, "<unknown>") << "flag index " << static_cast<int>(c.flag);

    trex::ConfigFlag parsed = static_cast<trex::ConfigFlag>(-1);
    EXPECT_TRUE(trex::config_flag_from_cli_name(name, parsed));
    EXPECT_EQ(parsed, c.flag);
  }

  trex::ConfigFlag untouched = trex::ConfigFlag::DisableTypeRounding;
  EXPECT_FALSE(trex::config_flag_from_cli_name("not-a-real-flag", untouched));
  EXPECT_EQ(untouched, trex::ConfigFlag::DisableTypeRounding);
  EXPECT_EQ(trex::config_flag_cli_name(static_cast<trex::ConfigFlag>(999)),
            std::string("<unknown>"));
}
