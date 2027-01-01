// GoogleMock suite for the worklist driver in `DataFlow::analyze<T>`.
//
// `DataFlow::analyze<T>` default-constructs fresh `T{}` temporaries for every seed,
// reset and init value, so no single fixture-owned mock can observe every call. A
// file-static hooks object owns the expectations and a thin `SpyElement` forwards
// every override, tagging each element with the IL PC it belongs to (`kInitTag`
// for seeded bottoms).

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <cstddef>
#include <memory>
#include <set>
#include <utility>
#include <vector>

#include <trex/dataflow.hpp>
#include <trex/il.hpp>

namespace {

using ::testing::_;
using ::testing::Invoke;
using ::testing::Return;

constexpr std::size_t kInitTag = static_cast<std::size_t>(-1);

std::shared_ptr<trex::Program> make_program()
{
  using namespace trex;
  Program prog = Program::create({ AddressSpace{ "ram", Endian::Little, 8 } });
  prog.begin_function("f", {}, 0x1000);
  prog.add_one_machine_instruction({
    Instruction{ 0x1000, Op(OpKind::Copy), Variable::varnode(0, 0, 8),
                 { Variable::varnode(0, 8, 8), Variable::unused() }, {} },
  });
  prog.add_one_machine_instruction({
    Instruction{ 0x1010, Op(OpKind::Return), Variable::unused(),
                 { Variable::varnode(0, 16, 8), Variable::unused() }, {} },
  });
  prog.add_one_machine_instruction({
    Instruction{ 0x1020, Op(OpKind::Copy), Variable::varnode(0, 24, 8),
                 { Variable::varnode(0, 32, 8), Variable::unused() }, {} },
  });
  prog.end_function();
  return std::make_shared<Program>(std::move(prog));
}

struct WorklistHooks
{
  MOCK_METHOD(std::unique_ptr<trex::DataFlowElement>, make_init, ());
  MOCK_METHOD(void, join_from, (std::size_t other_tag));
  MOCK_METHOD(std::unique_ptr<trex::DataFlowElement>, make_init_func_start,
              (const trex::ProgramSummary &summary, std::size_t fn_start));
  MOCK_METHOD(std::unique_ptr<trex::DataFlowElement>, make_transfer_function,
              (std::size_t il_pc, const trex::ProgramSummary &summary));
  MOCK_METHOD(bool, equals, (std::size_t new_tag));
  MOCK_METHOD(std::unique_ptr<trex::DataFlowElement>, clone, ());
};

struct Journal
{
  std::vector<std::size_t> transfer_pcs;
  std::vector<std::pair<std::size_t, std::size_t>> joins;   // (visit il_pc, predecessor OUT tag)
  std::vector<std::size_t> init_func_start_pcs;
  std::vector<std::size_t> equals_tags;
  std::size_t make_init_calls = 0;
  std::size_t clone_calls = 0;
  std::vector<std::size_t> pending_other_tags;
};

WorklistHooks *g_hooks = nullptr;
Journal *g_journal = nullptr;

class SpyElement : public trex::DataFlowElement
{
public:
  SpyElement() = default;
  explicit SpyElement(std::size_t tag) : tag_(tag) {}
  std::size_t tag() const { return tag_; }

  std::unique_ptr<trex::DataFlowElement> make_init() const override
  {
    ++g_journal->make_init_calls;
    return g_hooks->make_init();
  }

  void join_from(const trex::DataFlowElement &other) override
  {
    const std::size_t tag = static_cast<const SpyElement &>(other).tag();
    g_journal->pending_other_tags.push_back(tag);
    g_hooks->join_from(tag);
  }

  std::unique_ptr<trex::DataFlowElement> make_init_func_start(
      const trex::ProgramSummary &summary, std::size_t fn_start) const override
  {
    g_journal->init_func_start_pcs.push_back(fn_start);
    return g_hooks->make_init_func_start(summary, fn_start);
  }

  std::unique_ptr<trex::DataFlowElement> make_transfer_function(
      std::size_t il_pc, const trex::ProgramSummary &summary) const override
  {
    for ( std::size_t other : g_journal->pending_other_tags )
      g_journal->joins.emplace_back(il_pc, other);
    g_journal->pending_other_tags.clear();
    g_journal->transfer_pcs.push_back(il_pc);
    return g_hooks->make_transfer_function(il_pc, summary);
  }

  std::unique_ptr<trex::DataFlowElement> clone() const override
  {
    ++g_journal->clone_calls;
    return g_hooks->clone();
  }

  bool equals(const trex::DataFlowElement &other) const override
  {
    const std::size_t tag = static_cast<const SpyElement &>(other).tag();
    g_journal->equals_tags.push_back(tag);
    return g_hooks->equals(tag);
  }

private:
  std::size_t tag_ = kInitTag;
};

class DataFlowWorklist : public ::testing::Test
{
protected:
  void SetUp() override
  {
    journal_ = Journal{};
    g_hooks = &hooks_;
    g_journal = &journal_;
    program_ = make_program();
    summary_ = trex::ProgramSummary::compute_from(program_);
    ASSERT_EQ(program_->instructions.size(), (std::size_t)5);
  }

  void TearDown() override
  {
    EXPECT_TRUE(journal_.pending_other_tags.empty());
    g_hooks = nullptr;
    g_journal = nullptr;
  }

  static void check_contract(const trex::ProgramSummary &summary, const Journal &journal)
  {
    EXPECT_EQ(journal.equals_tags, journal.transfer_pcs);
    EXPECT_EQ(journal.equals_tags.size(), journal.transfer_pcs.size());

    std::size_t join_cursor = 0;
    for ( std::size_t il_pc : journal.transfer_pcs )
    {
      const std::size_t expected = summary.predecessors[il_pc].len();
      for ( std::size_t i = 0; i < expected; ++i )
      {
        ASSERT_LT(join_cursor, journal.joins.size());
        EXPECT_EQ(journal.joins[join_cursor].first, il_pc);
        const std::size_t pred_tag = journal.joins[join_cursor].second;
        if ( pred_tag != kInitTag )
        {
          EXPECT_TRUE(summary.predecessors[il_pc].contains(trex::ProgPoint::insn(pred_tag)));
        }
        ++join_cursor;
      }
    }
    EXPECT_EQ(join_cursor, journal.joins.size());

    std::size_t init_tag_joins = 0;
    for ( const auto &join : journal.joins )
    {
      if ( join.second == kInitTag )
      {
        ++init_tag_joins;
        EXPECT_EQ(join.first, (std::size_t)4);
      }
    }
    EXPECT_EQ(init_tag_joins, (std::size_t)1);
    EXPECT_EQ(journal.clone_calls, (std::size_t)0);
  }

  WorklistHooks hooks_;
  Journal journal_;
  std::shared_ptr<trex::Program> program_;
  std::shared_ptr<const trex::ProgramSummary> summary_;
};

} // namespace

TEST_F(DataFlowWorklist, SinglePassWhenOutNeverChanges)
{
  EXPECT_CALL(hooks_, clone()).Times(0);
  EXPECT_CALL(hooks_, make_init())
    .Times(15)
    .WillRepeatedly(Invoke([]() -> std::unique_ptr<trex::DataFlowElement> {
      return std::make_unique<SpyElement>(kInitTag);
    }));
  EXPECT_CALL(hooks_, make_init_func_start(_, _))
    .Times(2)
    .WillRepeatedly(Invoke([](const trex::ProgramSummary &,
                             std::size_t fn_start) -> std::unique_ptr<trex::DataFlowElement> {
      return std::make_unique<SpyElement>(fn_start);
    }));
  EXPECT_CALL(hooks_, make_transfer_function(_, _))
    .Times(5)
    .WillRepeatedly(Invoke([](std::size_t il_pc,
                             const trex::ProgramSummary &) -> std::unique_ptr<trex::DataFlowElement> {
      return std::make_unique<SpyElement>(il_pc);
    }));
  EXPECT_CALL(hooks_, join_from(_)).Times(5);
  EXPECT_CALL(hooks_, equals(_)).Times(5).WillRepeatedly(Return(true));

  trex::DataFlow::analyze<SpyElement>(summary_, 0);

  ASSERT_EQ(journal_.transfer_pcs, (std::vector<std::size_t>{ 0, 1, 2, 3, 4 }));
  ASSERT_EQ(journal_.equals_tags, (std::vector<std::size_t>{ 0, 1, 2, 3, 4 }));
  ASSERT_EQ(journal_.init_func_start_pcs, (std::vector<std::size_t>{ 0, 3 }));
  const std::vector<std::pair<std::size_t, std::size_t>> expected_joins = {
    { 1, 0 }, { 2, 1 }, { 4, 2 }, { 4, 3 }, { 4, kInitTag }
  };
  ASSERT_EQ(journal_.joins, expected_joins);
  ASSERT_EQ(journal_.make_init_calls, (std::size_t)15);
  ASSERT_EQ(journal_.clone_calls, (std::size_t)0);

  check_contract(*summary_, journal_);
}

TEST_F(DataFlowWorklist, RequeuesSuccessorsOnlyWhileOutChanges)
{
  EXPECT_CALL(hooks_, clone()).Times(0);
  EXPECT_CALL(hooks_, make_init())
    .Times(20)
    .WillRepeatedly(Invoke([]() -> std::unique_ptr<trex::DataFlowElement> {
      return std::make_unique<SpyElement>(kInitTag);
    }));
  EXPECT_CALL(hooks_, make_init_func_start(_, _))
    .Times(2)
    .WillRepeatedly(Invoke([](const trex::ProgramSummary &,
                             std::size_t fn_start) -> std::unique_ptr<trex::DataFlowElement> {
      return std::make_unique<SpyElement>(fn_start);
    }));
  EXPECT_CALL(hooks_, make_transfer_function(_, _))
    .Times(10)
    .WillRepeatedly(Invoke([](std::size_t il_pc,
                             const trex::ProgramSummary &) -> std::unique_ptr<trex::DataFlowElement> {
      return std::make_unique<SpyElement>(il_pc);
    }));
  EXPECT_CALL(hooks_, join_from(_)).Times(16);

  std::set<std::size_t> unstable;
  EXPECT_CALL(hooks_, equals(_))
    .Times(10)
    .WillRepeatedly(Invoke([&unstable](std::size_t tag) {
      return !unstable.insert(tag).second;
    }));

  trex::DataFlow::analyze<SpyElement>(summary_, 0);

  const std::vector<std::size_t> expected_pcs = { 0, 1, 2, 3, 4, 1, 2, 4, 4, 4 };
  ASSERT_EQ(journal_.transfer_pcs, expected_pcs);
  ASSERT_EQ(journal_.equals_tags, expected_pcs);
  ASSERT_EQ(journal_.init_func_start_pcs, (std::vector<std::size_t>{ 0, 3 }));
  const std::vector<std::pair<std::size_t, std::size_t>> expected_joins = {
    { 1, 0 }, { 2, 1 }, { 4, 2 }, { 4, 3 }, { 4, kInitTag },
    { 1, 0 }, { 2, 1 }, { 4, 2 }, { 4, 3 }, { 4, 4 },
    { 4, 2 }, { 4, 3 }, { 4, 4 },
    { 4, 2 }, { 4, 3 }, { 4, 4 }
  };
  ASSERT_EQ(journal_.joins, expected_joins);
  ASSERT_EQ(journal_.make_init_calls, (std::size_t)20);
  ASSERT_EQ(journal_.clone_calls, (std::size_t)0);

  check_contract(*summary_, journal_);
}
