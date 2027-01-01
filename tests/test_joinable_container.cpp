// Unit tests for the non-template `DelayedJoiner` part of the joinable container.

#include <gtest/gtest.h>

#include <optional>
#include <tuple>

#include <trex/error.hpp>
#include <trex/joinable_container.hpp>
#include <trex/structural.hpp>

TEST(JoinableContainer, DelayedJoinerSchedulesAndPopsInQueueOrder)
{
  using IndexPair = std::pair<trex::Index, trex::Index>;
  using JoinEntry = std::tuple<trex::Index, trex::Index, trex::Index>;
  trex::Container<trex::StructuralType> container;
  trex::DelayedJoiner joiner = trex::DelayedJoiner::new_for(container);
  const std::size_t cid = joiner.container_id();
  const trex::Index a{ cid, 1 };
  const trex::Index b{ cid, 2 };

  EXPECT_TRUE(joiner.is_empty());
  EXPECT_EQ(joiner.pop_index_pair(), std::nullopt);
  EXPECT_EQ(joiner.pop_clone_and_join(), std::nullopt);

  joiner.schedule(a, b);
  joiner.schedule(b, a);
  EXPECT_FALSE(joiner.is_empty());

  // LIFO pop order for index pairs.
  EXPECT_EQ(joiner.pop_index_pair(), std::make_optional(IndexPair{ b, a }));
  EXPECT_EQ(joiner.pop_index_pair(), std::make_optional(IndexPair{ a, b }));
  EXPECT_EQ(joiner.pop_index_pair(), std::nullopt);
  EXPECT_TRUE(joiner.is_empty());

  const trex::Index first = joiner.schedule_clone_and_join(a, b);
  const trex::Index second = joiner.schedule_clone_and_join(b, a);
  EXPECT_EQ(first.container_id, cid);
  EXPECT_EQ(second.container_id, cid);
  EXPECT_EQ(first.idx, (std::size_t)0);
  EXPECT_EQ(second.idx, (std::size_t)1);
  EXPECT_FALSE(joiner.is_empty());

  // FIFO pop order for clone-and-join entries.
  EXPECT_EQ(joiner.pop_clone_and_join(), std::make_optional(JoinEntry{ first, a, b }));
  EXPECT_EQ(joiner.pop_clone_and_join(), std::make_optional(JoinEntry{ second, b, a }));
  EXPECT_EQ(joiner.pop_clone_and_join(), std::nullopt);
  EXPECT_TRUE(joiner.is_empty());
}

TEST(JoinableContainer, DelayedJoinerSkipsSurelyEqualIndexes)
{
  trex::DelayedJoiner joiner;
  const trex::Index idx{ 0, 7 };
  joiner.schedule(idx, idx);
  EXPECT_TRUE(joiner.is_empty());
}

TEST(JoinableContainer, DelayedJoinerRejectsMismatchedContainerIds)
{
  trex::DelayedJoiner joiner;
  EXPECT_THROW(joiner.schedule(trex::Index{ 1, 0 }, trex::Index{ 0, 0 }), trex::InvariantError);
  EXPECT_THROW(joiner.schedule(trex::Index{ 0, 0 }, trex::Index{ 1, 0 }), trex::InvariantError);
}

TEST(JoinableContainer, DelayedJoinerWithoutFreshnessCounterRejectsReservation)
{
  trex::DelayedJoiner joiner;
  EXPECT_THROW(joiner.schedule_clone_and_join(trex::Index{ 0, 0 }, trex::Index{ 0, 1 }),
               trex::InvariantError);
}
