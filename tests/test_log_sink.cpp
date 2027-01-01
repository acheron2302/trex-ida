// GoogleMock suite for the logging seam (`trex::log::set_sink` / `reset_sink`).
//
// The sink is a plain function pointer; a StrictMock behind a trampoline makes any
// unexpected record a failure. These tests also pin the level filter and the debug
// record emitted by `DataFlow::analyze` for an unreachable non-FunctionStart
// instruction.

#include <algorithm>
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <cstddef>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <trex/dataflow.hpp>
#include <trex/il.hpp>
#include <trex/log.hpp>
#include <trex/reaching_definitions.hpp>

namespace {

using ::testing::AllOf;
using ::testing::ElementsAre;
using ::testing::Field;
using ::testing::_;

using KV = trex::log::KV;
using Level = trex::log::Level;

struct MockSink
{
  MOCK_METHOD(void, write, (Level, const std::string &, const std::vector<KV> &));
};

MockSink *g_sink = nullptr;

void sink_trampoline(Level level, const std::string &message, const std::vector<KV> &kv)
{
  g_sink->write(level, message, kv);
}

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

class LogSink : public ::testing::Test
{
protected:
  void SetUp() override
  {
    saved_level_ = trex::log::level();
    g_sink = &sink_;
    trex::log::set_sink(&sink_trampoline);
  }

  void TearDown() override
  {
    trex::log::reset_sink();
    trex::log::set_level(saved_level_);
    g_sink = nullptr;
  }

  testing::StrictMock<MockSink> sink_;
  Level saved_level_ = Level::Warn;
};

struct LogGlobalsGuard
{
  Level saved_level = trex::log::level();

  ~LogGlobalsGuard()
  {
    trex::log::reset_sink();
    trex::log::set_level(saved_level);
    trex::log::set_terminal_enabled(true);
    trex::log::set_log_file("");
  }
};

} // namespace

TEST(LogDefaultSink, WritesEscapedJsonLinesAndClampsBadLevels)
{
  const std::string path = "trex_log_default_sink_test.jsonl";
  std::remove(path.c_str());

  LogGlobalsGuard guard;
  trex::log::reset_sink();
  trex::log::set_terminal_enabled(false);
  trex::log::set_log_file(path);
  trex::log::set_level(Level::Trace);

  trex::log::error("q\"b\\n\nr\rt\tc\x01",
                   { { "k\"1", "v\\1\n2\r3\t4\x02" }, { "plain", "ok" } });
  trex::log::write(static_cast<Level>(99), "clamped high", {});
  trex::log::set_level(static_cast<Level>(-5));
  trex::log::write(static_cast<Level>(-1), "clamped low", {});

  std::ifstream in(path, std::ios::binary);
  ASSERT_TRUE(in.good());
  const std::string text((std::istreambuf_iterator<char>(in)),
                         std::istreambuf_iterator<char>());
  in.close();
  std::remove(path.c_str());

  EXPECT_NE(text.find("\"level\":\"ERROR\""), std::string::npos);
  EXPECT_NE(text.find("q\\\"b\\\\n\\nr\\rt\\tc\\u0001"), std::string::npos) << text;
  EXPECT_NE(text.find("\"k\\\"1\":\"v\\\\1\\n2\\r3\\t4\\u0002\""), std::string::npos) << text;
  EXPECT_NE(text.find("\"plain\":\"ok\""), std::string::npos);
  EXPECT_NE(text.find("clamped high"), std::string::npos);
  EXPECT_NE(text.find("clamped low"), std::string::npos);
  EXPECT_EQ(std::count(text.begin(), text.end(), '\n'), (std::ptrdiff_t)3);
}

TEST_F(LogSink, ForwardsRecordsWithTheirKeyValues)
{
  trex::log::set_level(Level::Warn);
  EXPECT_CALL(sink_, write(Level::Error, "boom",
                           ElementsAre(AllOf(Field(&KV::key, "k"), Field(&KV::value, "v")))));
  trex::log::error("boom", { { "k", "v" } });
}

TEST_F(LogSink, DropsRecordsBelowTheConfiguredLevel)
{
  trex::log::set_level(Level::Warn);
  EXPECT_CALL(sink_, write(_, _, _)).Times(0);
  trex::log::trace("t");
  trex::log::debug("d");
  trex::log::info("i");
  EXPECT_FALSE(trex::log::enabled(Level::Debug));
  EXPECT_TRUE(trex::log::enabled(Level::Warn));
}

TEST_F(LogSink, FollowsALevelChange)
{
  trex::log::set_level(Level::Trace);
  EXPECT_CALL(sink_, write(Level::Trace, "t", ElementsAre()));
  trex::log::trace("t");
}

TEST_F(LogSink, StopsForwardingAfterResetSink)
{
  trex::log::set_level(Level::Warn);
  trex::log::set_terminal_enabled(false);
  EXPECT_CALL(sink_, write(_, _, _)).Times(0);
  trex::log::reset_sink();
  trex::log::error("after reset");
  trex::log::set_terminal_enabled(true);
}

TEST_F(LogSink, DataFlowLogsAnInstructionWithoutPredecessors)
{
  trex::log::set_level(Level::Debug);
  const std::shared_ptr<trex::Program> program = make_program();
  EXPECT_CALL(sink_, write(Level::Debug,
                           "Non-FunctionStart instruction found to not have predecessor",
                           ElementsAre(AllOf(Field(&KV::key, "ilpc"), Field(&KV::value, "3")),
                                       Field(&KV::key, "ins"))));
  const std::shared_ptr<const trex::ProgramSummary> summary =
    trex::ProgramSummary::compute_from(program);
  trex::DataFlow::analyze<trex::ReachingDefinitionsElement>(summary, 0);
}
