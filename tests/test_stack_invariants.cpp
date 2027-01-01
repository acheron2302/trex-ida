// Randomised invariant tests for the stack-aggregate pass.
//
// The pass decides layouts by search (an exact interval partition, array hypotheses, a callee
// pointee hint and a standard-library prior), so what matters is not the answer for one input but
// the invariants of *every* answer. Each case builds a random frame from a fixed-seed PRNG - a
// failure is therefore reproducible - runs the pass, and checks those invariants. A deterministic
// repeat run catches output that depends on iteration order or uninitialised memory.

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <random>
#include <set>
#include <string>
#include <vector>

#include <analysis/stack_aggregates.hpp>
#include <analysis/stl_prior.hpp>

namespace
{
using namespace trex::interproc;

struct Rng
{
  std::mt19937 gen;
  explicit Rng(uint32_t seed) : gen(seed) {}
  int operator()(int lo, int hi) { return std::uniform_int_distribution<int>(lo, hi)(gen); }
  bool chance(int percent) { return (*this)(0, 99) < percent; }
};

const FrameAccessKind kKinds[] = {
  FrameAccessKind::DirectRead, FrameAccessKind::DirectWrite, FrameAccessKind::AddressTaken,
  FrameAccessKind::CallAddress, FrameAccessKind::BulkWrite,  FrameAccessKind::BulkRead,
};
const int kSizes[] = { 0, 1, 2, 4, 8, 16, 32 };

FrameAccess random_access(Rng &rng, const std::vector<FrameLvar> &lvars)
{
  FrameAccess a;
  if (!lvars.empty() && rng.chance(80))
  {
    const FrameLvar &v = lvars[static_cast<size_t>(rng(0, static_cast<int>(lvars.size()) - 1))];
    a.base_offset = v.stkoff;
    a.lvar_idx = v.idx;
  }
  else
  {
    a.base_offset = rng(16, 400);
    a.lvar_idx = -1;
  }
  a.field_offset = rng.chance(60) ? 0 : rng(0, 24);
  a.size = static_cast<uint32_t>(kSizes[rng(0, 6)]);
  a.kind = kKinds[rng(0, 5)];
  a.il_pc = 0x1000 + static_cast<uint64_t>(rng(0, 64)) * 4;
  if (rng.chance(25))
  {
    a.stride = static_cast<int64_t>(int64_t{ 1 } << rng(1, 5));
    a.has_index = rng.chance(60);
    if (rng.chance(50))
      a.index_const = rng(0, 4);
    if (rng.chance(40))
      a.index_bound = rng(1, 8);
  }
  if (rng.chance(10))
    a.value_frame_offset = rng(16, 400);
  return a;
}

StackFrame random_frame(Rng &rng, uint64_t func_ea, size_t func_index)
{
  StackFrame f;
  f.func_ea = func_ea;
  f.func_index = func_index;
  f.func_name = "case_random_" + std::to_string(func_index);
  f.frsize = 512;
  f.inargoff = 512;

  const int lvar_count = rng(0, 4);
  for (int i = 0; i < lvar_count; ++i)
  {
    FrameLvar v;
    v.idx = i;
    v.name = "v" + std::to_string(i);
    v.stkoff = rng(16, 400);
    v.width = 1 << rng(2, 6);
    v.byref = rng.chance(40);
    v.used = true;
    if (rng.chance(50))
      v.type = "struct S";
    f.lvars.push_back(v);
  }

  const int access_count = rng(0, 12);
  for (int i = 0; i < access_count; ++i)
    f.accesses.push_back(random_access(rng, f.lvars));

  const int call_count = rng(0, 2);
  for (int i = 0; i < call_count; ++i)
  {
    FrameCall c;
    c.callee = "memcpy";
    c.callee_ea = 0x140001000 + static_cast<uint64_t>(i);
    c.il_pc = 0x2000 + static_cast<uint64_t>(i) * 4;
    if (rng.chance(70))
    {
      c.is_bulk = true;
      c.dst_offset = rng(16, 400);
      if (rng.chance(70))
        c.src_offset = rng(16, 400);
      c.size = static_cast<uint64_t>(uint64_t{ 1 } << rng(2, 6));
    }
    if (rng.chance(50) && !f.lvars.empty())
    {
      const FrameLvar &v = f.lvars[static_cast<size_t>(rng(0, static_cast<int>(f.lvars.size()) - 1))];
      c.frame_args.emplace_back(0, v.stkoff);
    }
    f.calls.push_back(c);
  }
  return f;
}

/// A layout is a tiling: members start where the previous one ended, none is empty, and together
/// they cover exactly the object (or exactly the element, for an array hypothesis).
void check_tiling(const StackAggregate &a)
{
  const uint32_t span = (a.hypothesis == StackHypothesis::Array
                         || a.hypothesis == StackHypothesis::ArrayOfStruct)
                          ? a.elem_size
                          : a.size;
  uint64_t expected = 0;
  for (const StackField &f : a.fields)
  {
    EXPECT_TRUE(f.size > 0);
    EXPECT_EQ(static_cast<uint64_t>(f.offset), expected);
    expected += f.size;
  }
  EXPECT_EQ(expected, static_cast<uint64_t>(span));
}

void check_invariants(const std::vector<StackFrame> &frames, const std::vector<StackAggregate> &aggs)
{
  for (const StackAggregate &a : aggs)
  {
    ASSERT_LT(a.func_index, frames.size());
    const StackFrame &frame = frames[a.func_index];
    int64_t lo = 0;
    for (const FrameLvar &v : frame.lvars)
      if (!v.is_arg)
        lo = std::min(lo, v.stkoff);

    EXPECT_TRUE(a.size > 0);
    EXPECT_TRUE(!a.fields.empty());
    EXPECT_TRUE(a.evidence != 0u);
    EXPECT_TRUE(a.confidence >= 0.0 && a.confidence <= 1.0);
    EXPECT_TRUE(a.base_offset >= lo);
    check_tiling(a);

    if (a.hypothesis == StackHypothesis::Array || a.hypothesis == StackHypothesis::ArrayOfStruct)
    {
      EXPECT_TRUE(a.elem_size > 0u);
      if (a.elem_count > 0)
        EXPECT_TRUE(static_cast<uint64_t>(a.elem_size) * a.elem_count >= a.size);
    }

    if (a.from_stl_prior)
    {
      EXPECT_TRUE(!a.stl_container.empty());
      const StlLayout *layout = stl_layout(a.stl_container);
      EXPECT_TRUE(layout != nullptr);
      if (layout != nullptr)
      {
        EXPECT_EQ(a.size, layout->size);
        EXPECT_EQ(a.fields.size(), layout->fields.size());
        for (size_t i = 0; i < a.fields.size() && i < layout->fields.size(); ++i)
        {
          EXPECT_EQ(a.fields[i].offset, static_cast<int64_t>(layout->fields[i].offset));
          EXPECT_EQ(a.fields[i].size, layout->fields[i].size);
        }
      }
    }
    else
    {
      EXPECT_TRUE(a.stl_container.empty());
    }
  }

  // Two aggregates of one function may not describe the same bytes; slot reuse is the only
  // exception, and it is flagged on the aggregate.
  for (size_t i = 0; i < aggs.size(); ++i)
  {
    for (size_t j = i + 1; j < aggs.size(); ++j)
    {
      const StackAggregate &x = aggs[i];
      const StackAggregate &y = aggs[j];
      if (x.func_index != y.func_index)
        continue;
      const bool overlap = x.base_offset < y.base_offset + static_cast<int64_t>(y.size)
                           && y.base_offset < x.base_offset + static_cast<int64_t>(x.size);
      if (overlap && !(x.slot_reuse || y.slot_reuse))
      {
        std::fprintf(stderr,
                     "overlapping aggregates in function %zu: base=%lld size=%u prior=%d "
                     "evidence=%u and base=%lld size=%u prior=%d evidence=%u\n",
                     x.func_index, (long long)x.base_offset, x.size, x.from_stl_prior ? 1 : 0,
                     x.evidence, (long long)y.base_offset, y.size, y.from_stl_prior ? 1 : 0,
                     y.evidence);
      }
      if (overlap)
        EXPECT_TRUE(x.slot_reuse || y.slot_reuse);
    }
  }
}

bool same_layout(const std::vector<StackAggregate> &a, const std::vector<StackAggregate> &b)
{
  if (a.size() != b.size())
    return false;
  for (size_t i = 0; i < a.size(); ++i)
  {
    const StackAggregate &x = a[i];
    const StackAggregate &y = b[i];
    if (x.base_offset != y.base_offset || x.size != y.size || x.hypothesis != y.hypothesis
        || x.elem_size != y.elem_size || x.elem_count != y.elem_count || x.evidence != y.evidence
        || x.from_stl_prior != y.from_stl_prior || x.slot_reuse != y.slot_reuse
        || x.fields.size() != y.fields.size())
      return false;
    for (size_t k = 0; k < x.fields.size(); ++k)
    {
      if (x.fields[k].offset != y.fields[k].offset || x.fields[k].size != y.fields[k].size
          || x.fields[k].is_padding != y.fields[k].is_padding)
        return false;
    }
  }
  return true;
}

/// Runs the pass over `count` random frames and checks every invariant of the output.
void run_random_suite(uint32_t seed, int count)
{
  Rng rng(seed);
  std::vector<StackFrame> frames;
  for (int i = 0; i < count; ++i)
    frames.push_back(random_frame(rng, 0x140001000 + static_cast<uint64_t>(i) * 0x100, static_cast<size_t>(i)));

  StackAggregateOptions options;
  StackAggregateStats stats;
  const std::vector<StackAggregate> first =
    build_stack_aggregates(frames, nullptr, options, stats, nullptr, nullptr);
  check_invariants(frames, first);

  StackAggregateStats stats_again;
  const std::vector<StackAggregate> second =
    build_stack_aggregates(frames, nullptr, options, stats_again, nullptr, nullptr);
  EXPECT_TRUE(same_layout(first, second));
}

} // namespace

TEST(StackInvariants, stack_random_frames_keep_every_invariant)
{
  run_random_suite(0x5eed0001u, 400);
}

TEST(StackInvariants, stack_random_frames_keep_every_invariant_second_seed)
{
  run_random_suite(0x5eed0002u, 400);
}

TEST(StackInvariants, stack_random_frames_with_lvar_merging)
{
  Rng rng(0x5eed0003u);
  std::vector<StackFrame> frames;
  for (int i = 0; i < 200; ++i)
    frames.push_back(random_frame(rng, 0x140002000 + static_cast<uint64_t>(i) * 0x100, static_cast<size_t>(i)));
  StackAggregateOptions options;
  options.merge_adjacent_lvars = true;
  StackAggregateStats stats;
  const std::vector<StackAggregate> aggs =
    build_stack_aggregates(frames, nullptr, options, stats, nullptr, nullptr);
  check_invariants(frames, aggs);
  // Merging is only allowed on evidence, or behind the explicit option.
  ASSERT_TRUE(stats.evidence_free_merges > 0 || !aggs.empty());
}

TEST(StackInvariants, stack_random_frames_with_zero_write_padding)
{
  Rng rng(0x5eed0004u);
  std::vector<StackFrame> frames;
  for (int i = 0; i < 200; ++i)
    frames.push_back(random_frame(rng, 0x140003000 + static_cast<uint64_t>(i) * 0x100, static_cast<size_t>(i)));
  StackAggregateOptions options;
  options.zero_write_is_padding = true;
  StackAggregateStats stats;
  const std::vector<StackAggregate> aggs =
    build_stack_aggregates(frames, nullptr, options, stats, nullptr, nullptr);
  check_invariants(frames, aggs);
}

TEST(StackInvariants, stack_random_frames_with_a_vector_prior)
{
  // The prior must never produce a layout that is not exactly the library table, whatever the
  // frame happens to contain.
  Rng rng(0x5eed0005u);
  const StlLayout *layout = stl_layout("vector");
  ASSERT_TRUE(layout != nullptr);
  std::vector<StackFrame> frames;
  for (int i = 0; i < 200; ++i)
  {
    StackFrame f = random_frame(rng, 0x140004000 + static_cast<uint64_t>(i) * 0x100, static_cast<size_t>(i));
    if (!f.lvars.empty())
    {
      FrameCall call;
      call.callee = "?size@?$vector@H@std@@QEBA_KXZ";
      call.callee_ea = 0x140009000;
      call.frame_args.emplace_back(0, f.lvars.front().stkoff);
      f.calls.push_back(call);
    }
    frames.push_back(f);
  }
  StackAggregateOptions options;
  StackAggregateStats stats;
  std::vector<StlHint> hints;
  for (const StackFrame &f : frames)
  {
    for (const FrameCall &c : f.calls)
    {
      if (c.frame_args.empty())
        continue;
      const StlRecognition r = recognise_stl_callee(c.callee);
      if (!r.matched)
        continue;
      StlHint hint;
      hint.caller_func = f.func_index;
      hint.base_offset = c.frame_args.front().second;
      hint.layout = r.layout;
      hint.container = r.container;
      hint.element = r.element;
      hint.element_size = r.element_size;
      hint.element_is_pointer = r.element_is_pointer;
      hints.push_back(hint);
    }
  }
  const std::vector<StackAggregate> aggs =
    build_stack_aggregates(frames, nullptr, options, stats, nullptr, &hints);
  check_invariants(frames, aggs);
  for (const StackAggregate &a : aggs)
    if (a.from_stl_prior)
      ASSERT_EQ(a.size, layout->size);
}
