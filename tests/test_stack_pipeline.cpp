// Integration test for the stack-aggregate pass inside the pipeline (IDA-free).
//
// The pass has to survive the whole path: build the aggregates from a frame, materialise them as
// structural types, and make them reachable from serialization through an external-variable
// binding - otherwise a recovered stack struct would never reach the plan or the write-back.

#include <gtest/gtest.h>

#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <analysis/interproc.hpp>
#include <analysis/stack_aggregates.hpp>
#include <analysis/stack_frame.hpp>
#include <trex/il.hpp>
#include <trex/lifted_frontend.hpp>
#include <trex/serialize_structural.hpp>

namespace
{

using namespace trex::interproc;

/// One function that writes two registers; enough of a program for the SSA and the inference to
/// run. The stack-aggregate pass does not need the program to contain stack variables: it only
/// needs an SSA to resolve field types against.
const char *kLifted =
"PROGRAM\n\
name stack-pipeline-test\n\
big_endian false\n\
\n\
ADDRESS_SPACES\n\
        0 ram 8\n\
\n\
PCODE_LISTING\n\
        00100000 caller\n\
                Unaffected:\n\
                00100000 (register, 0x80, 8) COPY (const, 0x0, 8)\n\
                00100000 (register, 0x90, 8) LOAD (const, 0x0, 4) , (register, 0x80, 8)\n";

FrameAccess access(int64_t base, int64_t field, uint32_t size, FrameAccessKind kind)
{
  FrameAccess a;
  a.base_offset = base;
  a.field_offset = field;
  a.size = size;
  a.kind = kind;
  return a;
}

} // namespace

TEST(StackPipeline, stack_pipeline_binds_an_aggregate_to_an_external_variable)
{
  std::shared_ptr<trex::Program> program = trex::lift_program_from_lifted_text(kLifted);

  StackFrame frame;
  frame.func_ea = 0x140001000;
  frame.func_index = 0;
  frame.func_name = "caller";
  frame.frsize = 256;
  frame.inargoff = 256;
  frame.accesses = { access(64, 0, 4, FrameAccessKind::DirectWrite),
                     access(64, 8, 8, FrameAccessKind::DirectRead) };
  FrameLvar lvar;
  lvar.idx = 0;
  lvar.name = "n1";
  lvar.stkoff = 64;
  lvar.width = 16;
  frame.lvars = { lvar };

  const std::vector<StackFrame> frames = { frame };
  StackAggregateOptions options;
  Stats stats;
  const InterprocResult result = run_trex_pipeline_interproc(
    program, std::nullopt, {}, {}, /*aggregate_sites=*/true, /*global_closure=*/false, stats,
    nullptr, &frames, &options);

  ASSERT_EQ(result.stack_aggregates.size(), (size_t)1);
  const StackAggregate &agg = result.stack_aggregates[0];
  ASSERT_EQ(agg.base_offset, (int64_t)64);
  ASSERT_EQ(agg.size, (uint32_t)16);
  ASSERT_TRUE(agg.type_index.has_value());

  // The aggregate must be reachable through the lvar's external-variable key.
  const std::vector<StackBinding> bindings = stack_bindings(result.stack_aggregates, frames);
  ASSERT_EQ(bindings.size(), (size_t)1);
  if (bindings.empty())
    return;
  ASSERT_EQ(bindings[0].extvar, std::string("n1@caller@140001000"));

  ASSERT_TRUE(result.pipeline.types.has_value());
  if (!result.pipeline.types.has_value())
    return;
  const std::optional<trex::Index> bound =
    result.pipeline.types->index_of_type_for(trex::ExternalVariable(bindings[0].extvar));
  ASSERT_TRUE(bound.has_value());
}

TEST(StackPipeline, stack_pipeline_without_frames_is_unchanged)
{
  std::shared_ptr<trex::Program> program = trex::lift_program_from_lifted_text(kLifted);
  Stats stats;
  const InterprocResult result = run_trex_pipeline_interproc(
    program, std::nullopt, {}, {}, /*aggregate_sites=*/true, /*global_closure=*/false, stats);

  ASSERT_TRUE(result.stack_aggregates.empty());
  ASSERT_EQ(result.stack_stats.frames, (size_t)0);
  ASSERT_TRUE(result.pipeline.types.has_value());
}
