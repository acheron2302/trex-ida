// GoogleMock suite for the variable-name callback seam of
// `parse_serializable_structural_types<Var>(s, parse_var)`.
//
// The parser invokes `parse_var` once per VAR_MAP entry; a StrictMock pins the call
// order and proves the documented failure modes (unparseable variable, duplicate
// variable).

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <optional>
#include <string>

#include <trex/error.hpp>
#include <trex/il.hpp>
#include <trex/serialize_structural.hpp>

namespace {

using ::testing::_;
using ::testing::InSequence;
using ::testing::Return;

using trex::ExternalVariable;
using ParseFn = trex::detail::VarParseFn<ExternalVariable>;

struct MockVarParser
{
  MOCK_METHOD(std::optional<ExternalVariable>, parse, (const std::string &));
};

ParseFn as_parse_fn(MockVarParser &parser)
{
  return [&parser](const std::string &text) { return parser.parse(text); };
}

const char *const kText =
    "VAR_MAP\n"
    "\ta@f@00000001\tt0\n"
    "\tb@f@00000001\tt1\n"
    "\n"
    "STRUCTURAL_TYPES\n"
    "\tt0\n"
    "\t\tUPPER_BOUND_SIZE\t8\n"
    "\n"
    "\tt1\n"
    "\t\tUPPER_BOUND_SIZE\t8\n"
    "\n";

} // namespace

TEST(SerializeParse, ParsesVarMapThroughTheCallback)
{
  testing::StrictMock<MockVarParser> parser;
  {
    InSequence seq;
    EXPECT_CALL(parser, parse("a@f@00000001"))
      .WillOnce(Return(ExternalVariable("a@f@00000001")));
    EXPECT_CALL(parser, parse("b@f@00000001"))
      .WillOnce(Return(ExternalVariable("b@f@00000001")));
  }

  const auto parsed = trex::parse_serializable_structural_types<ExternalVariable>(
      kText, as_parse_fn(parser));
  ASSERT_TRUE(parsed.has_value());
  ASSERT_EQ(parsed->varmap().size(), (std::size_t)2);
  EXPECT_TRUE(parsed->varmap().contains(ExternalVariable("a@f@00000001")));
  EXPECT_TRUE(parsed->varmap().contains(ExternalVariable("b@f@00000001")));
  for ( const auto &[var, idx] : parsed->varmap() )
  {
    const std::string expected_name =
        var.name == "a@f@00000001" ? "t0" : "t1";
    EXPECT_EQ(parsed->type_name(idx), expected_name);
    EXPECT_EQ(parsed->type_at(idx).upper_bound_size, std::optional<std::size_t>(8));
  }
}

TEST(SerializeParse, RejectsAVariableTheCallbackCannotParse)
{
  testing::StrictMock<MockVarParser> parser;
  {
    InSequence seq;
    EXPECT_CALL(parser, parse("a@f@00000001"))
      .WillOnce(Return(ExternalVariable("a@f@00000001")));
    EXPECT_CALL(parser, parse("b@f@00000001"))
      .WillOnce(Return(std::optional<ExternalVariable>()));
  }

  const auto parsed = trex::parse_serializable_structural_types<ExternalVariable>(
      kText, as_parse_fn(parser));
  EXPECT_FALSE(parsed.has_value());
}

TEST(SerializeParse, RejectsADuplicateVariable)
{
  testing::StrictMock<MockVarParser> parser;
  EXPECT_CALL(parser, parse(_))
    .Times(2)
    .WillRepeatedly(Return(ExternalVariable("a@f@00000001")));

  EXPECT_THROW(trex::parse_serializable_structural_types<ExternalVariable>(
                   kText, as_parse_fn(parser)),
               trex::InvariantError);
}
