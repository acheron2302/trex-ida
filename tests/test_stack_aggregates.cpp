// Unit tests for the stack-local aggregate builder (`src/analysis/stack_aggregates.cpp`).
//
// Every case builds a `StackFrame` by hand - the same shape the IDA lifter fills in - and asserts
// on the recovered layout. The interesting cases are the ones where the exact interval partition
// and the greedy split rule disagree: a bulk initialisation must not turn its tail into a field,
// and two adjacent fields must not collapse into one member.

#include <gtest/gtest.h>

#include <cstdint>
#include <map>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include <analysis/stack_aggregates.hpp>
#include <analysis/stack_frame.hpp>
#include <analysis/stl_prior.hpp>

namespace
{

using namespace trex::interproc;

FrameAccess access(int64_t base, int64_t field, uint32_t size,
                   FrameAccessKind kind = FrameAccessKind::DirectWrite)
{
  FrameAccess a;
  a.base_offset = base;
  a.field_offset = field;
  a.size = size;
  a.kind = kind;
  return a;
}

FrameAccess address_taken(int64_t base)
{
  return access(base, 0, 0, FrameAccessKind::AddressTaken);
}

StackFrame frame_of(std::vector<FrameAccess> accesses,
                    std::vector<FrameLvar> lvars = {},
                    std::vector<FrameCall> calls = {})
{
  StackFrame f;
  f.func_ea = 0x140001000;
  f.func_index = 0;
  f.func_name = "f";
  f.frsize = 512;
  f.inargoff = 512;
  f.accesses = std::move(accesses);
  f.lvars = std::move(lvars);
  f.calls = std::move(calls);
  return f;
}

struct Built
{
  std::vector<StackAggregate> aggs;
  StackAggregateStats stats;
};

Built build(const std::vector<StackFrame> &frames, const StackAggregateOptions &options = {})
{
  Built b;
  b.aggs = build_stack_aggregates(frames, nullptr, options, b.stats);
  return b;
}

const StackField *field_at(const StackAggregate &a, int64_t offset)
{
  for (const StackField &f : a.fields)
    if (f.offset == offset)
      return &f;
  return nullptr;
}

/// Faithful port of `SquishySize::constrain` + the member emission of `to_c_like_type`
/// (`src/trex/aggregate_types.cpp`), used to pin the behaviour the interval partition replaces.
/// Returns `(offset, size, is_padding)` in offset order.
std::vector<std::tuple<int64_t, uint32_t, bool>> squishy_layout(
  const std::vector<std::pair<int64_t, uint32_t>> &observations)
{
  std::map<int64_t, int64_t> sizes;
  for (const auto &ob : observations)
  {
    const int64_t loc = ob.first;
    const int64_t len = ob.second;
    {
      auto it = sizes.upper_bound(loc);
      if (it == sizes.begin())
      {
        sizes.emplace(loc, len);
      }
      else
      {
        --it;
        const int64_t k = it->first;
        const int64_t v = it->second;
        if (k == loc)
        {
          if (v < len)
          {
            // ignore the longer new size
          }
          else if (v == len)
          {
            // nothing to do
          }
          else
          {
            sizes[k] = len;
            sizes.emplace(k + len, v - len);
          }
        }
        else
        {
          sizes.emplace(loc, len);
          if (k + v > loc)
            sizes[k] = loc - k;
        }
      }
    }
    {
      auto it = sizes.upper_bound(loc);
      if (it != sizes.end())
      {
        const int64_t k = it->first;
        if (loc + len > k)
          sizes[loc] = k - loc;
      }
    }
  }

  std::vector<std::tuple<int64_t, uint32_t, bool>> members;
  int64_t start = 0;
  for (const auto &kv : sizes)
  {
    if (kv.first > start)
      members.emplace_back(start, (uint32_t)(kv.first - start), true);
    members.emplace_back(kv.first, (uint32_t)kv.second, false);
    start = kv.first + kv.second;
  }
  return members;
}

} // namespace

TEST(StackAggregates, stack_struct_with_padding)
{
  const Built b = build({ frame_of({ access(64, 0, 4), access(64, 8, 8, FrameAccessKind::DirectRead) }) });
  ASSERT_EQ(b.aggs.size(), (size_t)1);
  const StackAggregate &a = b.aggs[0];
  ASSERT_EQ(a.base_offset, (int64_t)64);
  ASSERT_EQ(a.size, (uint32_t)16);
  ASSERT_TRUE(a.hypothesis == StackHypothesis::Struct);
  ASSERT_EQ(a.fields.size(), (size_t)3);
  ASSERT_TRUE(!a.fields[0].is_padding);
  ASSERT_EQ(a.fields[0].size, (uint32_t)4);
  ASSERT_TRUE(a.fields[1].is_padding);
  ASSERT_EQ(a.fields[1].size, (uint32_t)4);
  ASSERT_TRUE(!a.fields[2].is_padding);
  ASSERT_EQ(a.fields[2].offset, (int64_t)8);
  ASSERT_EQ(a.fields[2].size, (uint32_t)8);
}

TEST(StackAggregates, stack_two_adjacent_fields_stay_separate)
{
  // Merging the two 4-byte observations into one 8-byte member is never cheaper: both observations
  // would then have a size that differs from their member's.
  const Built b = build({ frame_of({ access(0, 0, 4), access(0, 4, 4) }) });
  ASSERT_EQ(b.aggs.size(), (size_t)1);
  const StackAggregate &a = b.aggs[0];
  ASSERT_EQ(a.fields.size(), (size_t)2);
  ASSERT_TRUE(!a.fields[0].is_padding);
  ASSERT_TRUE(!a.fields[1].is_padding);
  ASSERT_EQ(a.fields[1].offset, (int64_t)4);
}

TEST(StackAggregates, stack_bulk_write_does_not_become_a_field)
{
  // A 16-byte bulk fill plus two typed 4-byte stores. The greedy rule keeps the longer observation
  // and splits the remainder, and `to_c_like_type` emits every remainder as a *value* member - so
  // the tail of the fill survives as a field with an unconstrained type.
  const std::vector<std::pair<int64_t, uint32_t>> raw = { { 0, 16 }, { 0, 4 }, { 4, 4 } };
  const auto greedy = squishy_layout(raw);
  ASSERT_EQ(greedy.size(), (size_t)3);
  ASSERT_TRUE(!std::get<2>(greedy[2])); // the greedy rule calls the 8-byte tail a value member

  const Built b = build({ frame_of({ access(0, 0, 16, FrameAccessKind::BulkWrite),
                                     access(0, 0, 4),
                                     access(0, 4, 4) }) });
  ASSERT_EQ(b.aggs.size(), (size_t)1);
  const StackAggregate &a = b.aggs[0];
  ASSERT_EQ(a.fields.size(), (size_t)3);
  ASSERT_TRUE(!a.fields[0].is_padding);
  ASSERT_TRUE(!a.fields[1].is_padding);
  ASSERT_TRUE(a.fields[2].is_padding); // honest padding instead of an invented field
  ASSERT_EQ(a.fields[2].size, (uint32_t)8);
  ASSERT_TRUE(b.stats.suppressed_accesses >= 1);
}

TEST(StackAggregates, stack_array_of_structs_from_stride)
{
  FrameAccess a0 = access(0, 0, 8);
  a0.stride = 16;
  a0.has_index = true;
  a0.index_bound = 4;
  FrameAccess a1 = access(0, 8, 4);
  a1.stride = 16;
  a1.has_index = true;
  a1.index_bound = 4;
  FrameAccess a2 = access(0, 12, 4);
  a2.stride = 16;
  a2.has_index = true;
  a2.index_bound = 4;

  const Built b = build({ frame_of({ a0, a1, a2 }) });
  ASSERT_EQ(b.aggs.size(), (size_t)1);
  const StackAggregate &a = b.aggs[0];
  ASSERT_TRUE(a.hypothesis == StackHypothesis::ArrayOfStruct);
  ASSERT_EQ(a.elem_size, (uint32_t)16);
  ASSERT_EQ(a.elem_count, (uint32_t)4);
  ASSERT_EQ(a.size, (uint32_t)64);
  ASSERT_EQ(a.fields.size(), (size_t)3);
  ASSERT_EQ(a.fields[0].offset, (int64_t)0);
  ASSERT_EQ(a.fields[1].offset, (int64_t)8);
  ASSERT_EQ(a.fields[2].offset, (int64_t)12);
  // A constant loop bound is a real cap, not a guess: the extent it implies is not speculative.
  ASSERT_TRUE(!a.extent_speculative);
}

TEST(StackAggregates, stack_array_without_a_loop_bound_is_a_lower_bound)
{
  FrameAccess a0 = access(0, 0, 4);
  a0.stride = 8;
  a0.has_index = true;
  const Built b = build({ frame_of({ a0 }) });
  ASSERT_EQ(b.aggs.size(), (size_t)1);
  const StackAggregate &a = b.aggs[0];
  ASSERT_TRUE(a.hypothesis == StackHypothesis::Array);
  ASSERT_EQ(a.elem_size, (uint32_t)8);
  ASSERT_EQ(a.elem_count, (uint32_t)2); // one element beyond the base field, nothing more
  ASSERT_TRUE(a.extent_speculative);
}

TEST(StackAggregates, stack_array_size_covers_the_recovered_count)
{
  // The count may come from the decompiler's allocation, which is larger than what the accesses
  // prove; the emitted `T[N]` has to cover as many bytes as the count says.
  FrameAccess a0 = access(0, 0, 4);
  a0.stride = 4;
  a0.has_index = true;
  FrameLvar v;
  v.idx = 0;
  v.name = "a";
  v.stkoff = 0;
  v.width = 72;
  v.type = "_DWORD[18]";
  const Built b = build({ frame_of({ a0 }, { v }) });
  ASSERT_EQ(b.aggs.size(), (size_t)1);
  const StackAggregate &a = b.aggs[0];
  ASSERT_EQ(a.elem_count, (uint32_t)18);
  ASSERT_EQ(a.size, (uint32_t)72);
  ASSERT_TRUE(a.layout_approximate);
}

TEST(StackAggregates, stack_array_needs_stride_evidence_by_default)
{
  // Two field offsets and an lvar the decompiler typed as an array, but no recovered stride:
  // the struct hypothesis must win, because nothing proves the fields repeat.
  FrameLvar v;
  v.idx = 0;
  v.name = "a";
  v.stkoff = 64;
  v.width = 32;
  v.type = "_DWORD[8]";
  const Built b = build({ frame_of({ access(64, 0, 4), access(64, 8, 4) }, { v }) });
  ASSERT_EQ(b.aggs.size(), (size_t)1);
  ASSERT_TRUE(b.aggs[0].hypothesis == StackHypothesis::Struct);
}

TEST(StackAggregates, stack_adjacent_independent_locals_are_not_merged)
{
  // TIE's result: direct accesses to adjacent locals are indistinguishable from field accesses.
  // With no evidence linking them, neither region even qualifies as an aggregate.
  const Built b = build({ frame_of({ access(64, 0, 8), access(80, 0, 8) }) });
  ASSERT_EQ(b.aggs.size(), (size_t)0);
}

TEST(StackAggregates, stack_bulk_copy_merges_the_regions_it_covers)
{
  FrameCall call;
  call.callee = "memcpy";
  call.is_bulk = true;
  call.dst_offset = 64;
  call.size = 16;

  const Built b = build({ frame_of({ access(64, 0, 4), access(72, 0, 4) }, {}, { call }) });
  ASSERT_EQ(b.aggs.size(), (size_t)1);
  const StackAggregate &a = b.aggs[0];
  ASSERT_EQ(a.base_offset, (int64_t)64);
  ASSERT_EQ(a.size, (uint32_t)16);
  ASSERT_TRUE((a.evidence & kEvBulk) != 0);
  // The bulk copy is suppressed, so the two typed fields survive with padding around them.
  const StackField *f0 = field_at(a, 0);
  const StackField *f8 = field_at(a, 8);
  ASSERT_TRUE(f0 != nullptr && !f0->is_padding);
  ASSERT_TRUE(f8 != nullptr && !f8->is_padding);
  ASSERT_EQ(b.stats.evidence_free_merges, (size_t)0);
}

TEST(StackAggregates, stack_bulk_copy_does_not_stretch_the_source_region)
{
  // `memcpy(dst, src, 24)` touches two regions. The observation belongs to the region it is in:
  // placing it at `dst_offset` in the *source* region would put it outside that region and stretch
  // the recovered object past its real extent.
  FrameCall call;
  call.callee = "memcpy";
  call.is_bulk = true;
  call.dst_offset = 56;
  call.src_offset = 32;
  call.size = 24;

  const Built b = build({ frame_of({ access(32, 0, 4), access(32, 8, 8),
                                     access(56, 0, 4), access(56, 8, 8) },
                                   {}, { call }) });
  ASSERT_EQ(b.aggs.size(), (size_t)2);
  for (const StackAggregate &a : b.aggs)
  {
    ASSERT_EQ(a.size, (uint32_t)24);
    for (const StackField &f : a.fields)
      ASSERT_TRUE(f.offset + (int64_t)f.size <= 24);
  }
}

TEST(StackAggregates, stack_stl_prior_supplies_the_layout)
{
  // The object is only handed to a helper: no field of it is ever accessed in this function, so
  // nothing but the callee identity can say what it is. The decompiler's own lvar supplies the
  // corroborating extent - the prior is only applied to an object that is exactly as large as the
  // container claims, which is what keeps MSVC's `_Guard` arguments out.
  FrameLvar v;
  v.idx = 0;
  v.name = "v";
  v.stkoff = 64;
  v.width = 24;
  v.used = true;

  FrameCall call;
  call.callee = "?size@?$vector@H@std@@QEBA_KXZ";
  call.callee_ea = 0x140002000;
  call.frame_args = { { 0, 64 } };

  StlHint hint;
  hint.caller_func = 0;
  hint.base_offset = 64;
  hint.layout = stl_layout("vector");
  hint.container = "vector";
  hint.element = "H";
  hint.element_size = 4;

  Built b;
  const std::vector<StlHint> hints = { hint };
  b.aggs = build_stack_aggregates({ frame_of({ address_taken(64) }, { v }, { call }) }, nullptr,
                                  StackAggregateOptions{}, b.stats, nullptr, &hints);
  ASSERT_EQ(b.aggs.size(), (size_t)1);
  const StackAggregate &a = b.aggs[0];
  ASSERT_TRUE(a.from_stl_prior);
  ASSERT_EQ(a.stl_container, std::string("vector"));
  ASSERT_EQ(a.size, (uint32_t)24);
  ASSERT_EQ(a.fields.size(), (size_t)3);
  ASSERT_EQ(a.fields[0].offset, (int64_t)0);
  ASSERT_EQ(a.fields[1].offset, (int64_t)8);
  ASSERT_EQ(a.fields[2].offset, (int64_t)16);
  ASSERT_TRUE(a.fields[0].prior_pointer);
  ASSERT_EQ(b.stats.stl_prior_aggregates, (size_t)1);
}

TEST(StackAggregates, stack_stl_prior_is_dropped_when_an_access_contradicts_it)
{
  // An 8-byte access at offset 20 runs past a 24-byte vector: the object cannot be one.
  FrameCall call;
  call.callee = "?size@?$vector@H@std@@QEBA_KXZ";
  call.frame_args = { { 0, 64 } };

  StlHint hint;
  hint.caller_func = 0;
  hint.base_offset = 64;
  hint.layout = stl_layout("vector");
  hint.container = "vector";

  Built b;
  const std::vector<StlHint> hints = { hint };
  b.aggs = build_stack_aggregates({ frame_of({ address_taken(64), access(64, 20, 8) }, {}, { call }) },
                                  nullptr, StackAggregateOptions{}, b.stats, nullptr, &hints);
  for (const StackAggregate &a : b.aggs)
    ASSERT_TRUE(!a.from_stl_prior);
  ASSERT_EQ(b.stats.stl_prior_aggregates, (size_t)0);
}

TEST(StackAggregates, stack_stl_prior_is_dropped_when_the_region_is_larger)
{
  // The region is 32 bytes; a vector is 24.
  FrameCall call;
  call.callee = "?size@?$vector@H@std@@QEBA_KXZ";
  call.frame_args = { { 0, 64 } };

  StlHint hint;
  hint.caller_func = 0;
  hint.base_offset = 64;
  hint.layout = stl_layout("vector");
  hint.container = "vector";

  Built b;
  const std::vector<StlHint> hints = { hint };
  b.aggs = build_stack_aggregates({ frame_of({ address_taken(64), access(64, 28, 4) }, {}, { call }) },
                                  nullptr, StackAggregateOptions{}, b.stats, nullptr, &hints);
  for (const StackAggregate &a : b.aggs)
    ASSERT_TRUE(!a.from_stl_prior);
}

TEST(StackAggregates, stack_address_taken_scalar_is_not_an_aggregate)
{
  const Built b = build({ frame_of({ access(64, 0, 8), address_taken(64) }) });
  ASSERT_EQ(b.aggs.size(), (size_t)0);
}

TEST(StackAggregates, stack_pointer_field_records_its_pointee)
{
  FrameAccess next = access(64, 8, 8);
  next.value_frame_offset = 32;
  const Built b = build({ frame_of({ access(64, 0, 4), next }) });
  ASSERT_EQ(b.aggs.size(), (size_t)1);
  const StackField *f = field_at(b.aggs[0], 8);
  ASSERT_TRUE(f != nullptr);
  if (f != nullptr)
  {
    ASSERT_EQ(f->pointee_frame_offsets.size(), (size_t)1);
    ASSERT_EQ(f->pointee_frame_offsets[0], (int64_t)32);
  }
}

TEST(StackAggregates, stack_accesses_outside_the_local_area_are_ignored)
{
  // An incoming stack argument is not a local: its region must never be built.
  StackFrame f = frame_of({ access(600, 0, 8), access(64, 0, 4), access(64, 4, 4) });
  f.inargoff = 512;
  const Built b = build({ f });
  ASSERT_EQ(b.aggs.size(), (size_t)1);
  ASSERT_EQ(b.aggs[0].base_offset, (int64_t)64);
}

TEST(StackAggregates, stack_evidence_free_merge_is_opt_in)
{
  // Two adjacent regions with one field each and no linking evidence: the merge only happens when
  // the caller explicitly asks for it, and it is counted.
  StackAggregateOptions options;
  options.merge_adjacent_lvars = true;
  const Built b = build({ frame_of({ access(64, 0, 4), access(68, 0, 4) }) }, options);
  ASSERT_EQ(b.aggs.size(), (size_t)1);
  ASSERT_EQ(b.stats.evidence_free_merges, (size_t)1);
}

TEST(StackAggregates, stack_greedy_layout_truncates_the_unobserved_tail)
{
  // Upstream's `to_c_like_type` emits padding only for gaps *between* entries, so with the bulk
  // fill suppressed the greedy rule drops the whole unobserved tail: the type it produces is
  // shorter than the region it describes. The interval partition keeps the tail as padding.
  StackAggregateOptions options;
  options.greedy_layout = true;
  const Built b = build({ frame_of({ access(0, 0, 16, FrameAccessKind::BulkWrite),
                                     access(0, 0, 4),
                                     access(0, 4, 4) }) },
                        options);
  ASSERT_EQ(b.aggs.size(), (size_t)1);
  ASSERT_EQ(b.aggs[0].fields.size(), (size_t)2);
  ASSERT_EQ(b.aggs[0].size, (uint32_t)16); // the region is 16 bytes, the members cover 8
}

TEST(StackAggregates, stack_greedy_layout_turns_a_bulk_tail_into_a_field)
{
  // The defect the suppression rule exists for: without suppression the greedy rule keeps the
  // longer observation and splits the remainder, and every remainder becomes a *value* member.
  StackAggregateOptions options;
  options.greedy_layout = true;
  options.suppress_bulk_accesses = false;
  const Built b = build({ frame_of({ access(0, 0, 16, FrameAccessKind::BulkWrite),
                                     access(0, 0, 4),
                                     access(0, 4, 4) }) },
                        options);
  ASSERT_EQ(b.aggs.size(), (size_t)1);
  ASSERT_EQ(b.aggs[0].fields.size(), (size_t)3);
  ASSERT_TRUE(!b.aggs[0].fields[2].is_padding);
  ASSERT_EQ(b.aggs[0].fields[2].offset, (int64_t)8);
  ASSERT_EQ(b.aggs[0].fields[2].size, (uint32_t)8);
}

TEST(StackAggregates, stack_frame_wide_bulk_fill_does_not_merge_objects)
{
  // MSVC's `0xCC` frame initialisation is one wide store (or one `memset`) over the whole local
  // area. It covers three unrelated lvars here, so it must not become a region or merge them.
  FrameLvar a;
  a.idx = 0;
  a.name = "a";
  a.stkoff = 64;
  a.width = 16;
  FrameLvar b;
  b.idx = 1;
  b.name = "b";
  b.stkoff = 80;
  b.width = 32;
  FrameLvar c;
  c.idx = 2;
  c.name = "c";
  c.stkoff = 112;
  c.width = 64;

  FrameCall call;
  call.callee = "memset";
  call.is_bulk = true;
  call.dst_offset = 64;
  call.size = 112;

  const Built built = build({ frame_of({ access(64, 0, 4), access(64, 8, 8) }, { a, b, c },
                                        { call }) });
  ASSERT_EQ(built.aggs.size(), (size_t)1);
  ASSERT_EQ(built.aggs[0].base_offset, (int64_t)64);
  ASSERT_EQ(built.aggs[0].size, (uint32_t)16); // not the whole 112-byte fill
}

TEST(StackAggregates, stack_reused_slot_is_not_an_aggregate)
{
  // Two different lvars over the same bytes: the decompiler reused one slot for two objects with
  // disjoint lifetimes. Turning the region into one aggregate would merge two different things.
  FrameLvar x;
  x.idx = 0;
  x.name = "x";
  x.stkoff = 64;
  x.width = 16;
  FrameLvar y;
  y.idx = 1;
  y.name = "y";
  y.stkoff = 68;
  y.width = 8;

  const Built b = build({ frame_of({ access(64, 0, 4), access(64, 8, 8) }, { x, y }) });
  ASSERT_EQ(b.aggs.size(), (size_t)0);
  ASSERT_EQ(b.stats.slot_reuse_regions, (size_t)1);
}

TEST(StackAggregates, stack_array_with_overlapping_accesses_is_approximate)
{
  // An access longer than the stride means the accesses overlap: the element size has to grow to
  // the access length and the layout is only approximate (WYSINWYX SI2ASI).
  FrameAccess a = access(0, 0, 12);
  a.stride = 8;
  a.has_index = true;
  const Built b = build({ frame_of({ a }) });
  ASSERT_EQ(b.aggs.size(), (size_t)1);
  ASSERT_EQ(b.aggs[0].elem_size, (uint32_t)12);
  ASSERT_TRUE(b.aggs[0].layout_approximate);
}

TEST(StackAggregates, stack_tiling_fill_does_not_become_a_field)
{
  // `Rec recs[5]{}` is zeroed with 16-byte stores at 0, 16, 32, ...: without the fill rule every
  // store becomes a 16-byte field that forbids any cut inside it, and the real field accesses that
  // share those bases are lost.
  std::vector<FrameAccess> accs;
  for (int i = 0; i < 4; ++i)
    accs.push_back(access(0, 16 * i, 16));
  accs.push_back(access(0, 0, 4, FrameAccessKind::DirectRead));
  accs.push_back(access(0, 8, 8, FrameAccessKind::DirectRead));

  const Built b = build({ frame_of(accs) });
  ASSERT_EQ(b.aggs.size(), (size_t)1);
  const StackAggregate &a = b.aggs[0];
  // Only the two real reads survive as fields; the fill is suppressed.
  size_t value_fields = 0;
  for (const StackField &f : a.fields)
    if (!f.is_padding)
      ++value_fields;
  ASSERT_EQ(value_fields, (size_t)2);
}

TEST(StackAggregates, stack_zero_write_padding_is_opt_in)
{
  // `mov #0, a@4` between an int and a pointer: a zero fill of the padding, or a real field. By
  // access pattern alone the two are indistinguishable, so the choice is an option.
  FrameAccess value = access(0, 0, 4);
  FrameAccess pad = access(0, 4, 4);
  pad.value_is_const = true;
  pad.value_const = 0;
  FrameAccess next = access(0, 8, 8, FrameAccessKind::DirectRead);

  const Built off = build({ frame_of({ value, pad, next }) });
  ASSERT_EQ(off.aggs.size(), (size_t)1);
  ASSERT_EQ(off.aggs[0].fields.size(), (size_t)3);
  ASSERT_TRUE(!off.aggs[0].fields[1].is_padding);

  StackAggregateOptions options;
  options.zero_write_is_padding = true;
  const Built on = build({ frame_of({ value, pad, next }) }, options);
  ASSERT_EQ(on.aggs.size(), (size_t)1);
  ASSERT_EQ(on.aggs[0].fields.size(), (size_t)3);
  ASSERT_TRUE(on.aggs[0].fields[1].is_padding);
}
