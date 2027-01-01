// Unit tests for the STL layout-shape recognition method.

#include <gtest/gtest.h>

#include <cstdint>
#include <map>
#include <vector>

#include <analysis/stl_id.hpp>
#include <analysis/stl_id_detail.hpp>

namespace {

using namespace trex::interproc;

StlFuncFeatures make_feature(uint64_t ea, const std::string &name)
{
  StlFuncFeatures f;
  f.ea = ea;
  f.name = name;
  return f;
}

struct CtxParts
{
  std::vector<StlFuncFeatures> features;
  StlDbFacts facts;
  std::vector<StlRefRow> refs;
  StlIdOptions options;
  detail::StlRunIndexes indexes;
  detail::StlMethodContext ctx;

  CtxParts() : ctx{ features, facts, refs, options, indexes, nullptr, true, {} } {}
};

} // namespace

TEST(StlMethodLayout, RecognizesUniqueLayoutAndSkipsAmbiguousOrUnmatchedShapes)
{
  StlFuncFeatures target = make_feature(0x2000, "sub_140002000");
  target.arg0_offsets = { 0, 8 };
  target.alloc_sizes = { 24 };

  StlFuncFeatures empty_offsets = make_feature(0x2100, "sub_140002100");
  empty_offsets.alloc_sizes = { 24 };

  StlFuncFeatures one_offset = make_feature(0x2200, "sub_140002200");
  one_offset.arg0_offsets = { 0 };
  one_offset.alloc_sizes = { 24 };

  StlFuncFeatures outside = make_feature(0x2300, "sub_140002300");
  outside.arg0_offsets = { 0, 100 };
  outside.alloc_sizes = { 24 };

  StlFuncFeatures ambiguous = make_feature(0x2400, "sub_140002400");
  ambiguous.arg0_offsets = { 0, 8 };
  ambiguous.alloc_sizes = { 16 };

  StlFuncFeatures wrong_alloc = make_feature(0x2500, "sub_140002500");
  wrong_alloc.arg0_offsets = { 0, 8 };
  wrong_alloc.alloc_sizes = { 999 };

  CtxParts parts;
  parts.features = { target, empty_offsets, one_offset, outside, ambiguous, wrong_alloc };
  parts.indexes = detail::build_stl_indexes(parts.features, parts.refs);

  const detail::StlCandidateRows rows = detail::method_layout(parts.ctx);
  ASSERT_EQ(rows.size(), (size_t)1);
  EXPECT_EQ(rows[0].first, (size_t)0);
  ASSERT_EQ(rows[0].second.containers.size(), (size_t)1);
  EXPECT_EQ(rows[0].second.containers[0], std::string("vector"));
  EXPECT_DOUBLE_EQ(rows[0].second.confidence, 0.6);
  EXPECT_EQ(rows[0].second.evidence,
            std::string("layout offsets with matching allocation size"));

  const detail::StlCandidateRows via_switch =
      detail::run_stl_method(StlIdMethod::LayoutShape, parts.ctx);
  EXPECT_EQ(via_switch.size(), (size_t)1);
  EXPECT_TRUE(detail::run_stl_method(static_cast<StlIdMethod>(255), parts.ctx).empty());
}

TEST(StlMethodLayout, AcceptsAllocationSizeFromACaller)
{
  StlFuncFeatures target = make_feature(0x2000, "sub_140002000");
  target.arg0_offsets = { 0, 8, 16 };

  StlFuncFeatures caller = make_feature(0x3000, "sub_140003000");
  caller.alloc_sizes = { 24 };
  caller.callees.push_back({ target.ea, target.name });

  CtxParts parts;
  parts.features = { target, caller };
  parts.indexes = detail::build_stl_indexes(parts.features, parts.refs);

  const detail::StlCandidateRows rows = detail::method_layout(parts.ctx);
  ASSERT_EQ(rows.size(), (size_t)1);
  EXPECT_EQ(rows[0].first, (size_t)0);
  EXPECT_EQ(rows[0].second.containers[0], std::string("vector"));
}
