// Round-trip and malformed-input tests for structural-type serialization.

#include <gtest/gtest.h>

#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>

#include <trex/error.hpp>
#include <trex/il.hpp>
#include <trex/serialize_structural.hpp>
#include <trex/structural.hpp>

namespace {

using trex::ExternalVariable;
using trex::Index;
using trex::IndexMap;
using trex::SerializableStructuralTypes;
using trex::StructuralType;

std::optional<ExternalVariable> parse_var(const std::string &s)
{
  return ExternalVariable(s);
}

trex::detail::VarParseFn<ExternalVariable> parse_fn()
{
  return [](const std::string &s) { return parse_var(s); };
}

StructuralType make_target()
{
  StructuralType t;
  t.upper_bound_size = 8;
  t.copy_sizes = { 1, 2, 4, 8 };
  t.zero_comparable = true;
  t.observed_boolean = true;
  t.observed_code = true;
  t.observed_array = true;
  return t;
}

StructuralType make_rich()
{
  StructuralType t;
  t.upper_bound_size = 16;
  t.copy_sizes = { 1, 8, 16 };
  t.zero_comparable = true;
  t.observed_boolean = true;
  t.integer_ops = {
    { trex::IntegerOp::Add, 8 }, { trex::IntegerOp::SDiv, 4 },
    { trex::IntegerOp::SRem, 4 }, { trex::IntegerOp::TwosComplement, 8 },
    { trex::IntegerOp::SignExtendSrc, 4 }, { trex::IntegerOp::SignExtendTgt, 8 },
    { trex::IntegerOp::SRightShift, 8 },
  };
  t.boolean_ops = {
    { trex::BooleanOp::Negate, 1 }, { trex::BooleanOp::And, 1 },
    { trex::BooleanOp::Or, 1 }, { trex::BooleanOp::Xor, 1 },
  };
  t.float_ops = {
    { trex::FloatOp::Add, 4 }, { trex::FloatOp::Sub, 4 },
    { trex::FloatOp::Mult, 4 }, { trex::FloatOp::Div, 4 },
    { trex::FloatOp::Eq, 4 }, { trex::FloatOp::Neq, 4 },
    { trex::FloatOp::Lt, 4 }, { trex::FloatOp::LEq, 4 },
    { trex::FloatOp::Sqrt, 4 }, { trex::FloatOp::Abs, 4 },
    { trex::FloatOp::Neg, 4 }, { trex::FloatOp::Ceil, 4 },
    { trex::FloatOp::Floor, 4 }, { trex::FloatOp::Round, 4 },
    { trex::FloatOp::ConvertFromInt, 4 }, { trex::FloatOp::ConvertToIntTrunc, 4 },
    { trex::FloatOp::ConvertFromDifferentSizedFloat, 4 },
    { trex::FloatOp::ConvertToDifferentSizedFloat, 4 },
  };
  t.observed_code = true;
  t.observed_array = true;
  return t;
}

} // namespace

TEST(SerializeStructural, RoundTripsAllSerializedFields)
{
  trex::Container<StructuralType> types;
  const Index target = types.insert(make_target());
  const Index ilconst = types.insert(StructuralType{});
  types.get_mut(ilconst).is_type_for_il_constant_variable = true;
  const Index root = types.insert(make_rich());
  types.get_mut(root).pointer_to = target;
  types.get_mut(root).colocated_struct_fields[4] = target;
  types.get_mut(root).colocated_struct_fields[16] = ilconst;

  std::map<ExternalVariable, Index> varmap;
  varmap.emplace(ExternalVariable("root@f@00000001"), root);
  varmap.emplace(ExternalVariable("target@f@00000001"), target);
  varmap.emplace(ExternalVariable("ilconst@f@00000001"), ilconst);
  SerializableStructuralTypes<ExternalVariable> serializable(
      std::move(varmap), IndexMap<std::string>(), std::move(types));

  const std::string text = serializable.serialize();
  EXPECT_NE(text.find("COPY_SIZES\t{1, 8, 16}"), std::string::npos);
  EXPECT_NE(text.find("INTEGER_OPS\t{"), std::string::npos);
  EXPECT_NE(text.find("BOOLEAN_OPS\t{"), std::string::npos);
  EXPECT_NE(text.find("FLOAT_OPS\t{"), std::string::npos);
  EXPECT_NE(text.find("ZERO_COMPARABLE"), std::string::npos);
  EXPECT_NE(text.find("OBSERVED_BOOLEAN"), std::string::npos);
  EXPECT_NE(text.find("POINTER_TO\t"), std::string::npos);
  EXPECT_NE(text.find("OBSERVED_CODE"), std::string::npos);
  EXPECT_NE(text.find("COLOCATED_STRUCT_FIELDS\t4\t"), std::string::npos);
  EXPECT_NE(text.find("OBSERVED_ARRAY"), std::string::npos);
  EXPECT_NE(text.find("IS_TYPE_FOR_IL_CONSTANT_VARIABLE"), std::string::npos);

  const auto parsed = trex::parse_serializable_structural_types<ExternalVariable>(
      text, parse_fn());
  ASSERT_TRUE(parsed.has_value());
  EXPECT_EQ(parsed->serialize(), text);
  EXPECT_EQ(parsed->varmap().size(), (size_t)3);
  EXPECT_TRUE(parsed->index_of_type_for(ExternalVariable("root@f@00000001")).has_value());
  EXPECT_FALSE(parsed->index_of_type_for(ExternalVariable("nope")).has_value());

  const Index r_idx = *parsed->index_of_type_for(ExternalVariable("root@f@00000001"));
  const StructuralType &r = parsed->type_at(r_idx);
  EXPECT_EQ(r.upper_bound_size, std::optional<size_t>(16));
  EXPECT_EQ(r.copy_sizes, (std::set<size_t>{ 1, 8, 16 }));
  EXPECT_TRUE(r.zero_comparable);
  EXPECT_TRUE(r.observed_boolean);
  EXPECT_TRUE(r.observed_code);
  EXPECT_TRUE(r.observed_array);
  ASSERT_TRUE(r.pointer_to.has_value());
  EXPECT_EQ(r.colocated_struct_fields.size(), (size_t)2);
  EXPECT_EQ(r.integer_ops.size(), (size_t)7);
  EXPECT_EQ(r.boolean_ops.size(), (size_t)4);
  EXPECT_EQ(r.float_ops.size(), (size_t)18);

  const Index i_idx = *parsed->index_of_type_for(ExternalVariable("ilconst@f@00000001"));
  EXPECT_TRUE(parsed->type_at(i_idx).is_type_for_il_constant_variable);
  EXPECT_EQ(parsed->type_at(*r.pointer_to).upper_bound_size, std::optional<size_t>(8));

  // Auto-naming and custom-name fallbacks.
  EXPECT_FALSE(parsed->type_name(r_idx).empty());
  EXPECT_TRUE(parsed->try_type_name(r_idx).has_value());
  EXPECT_EQ(*parsed->try_type_name(r_idx), parsed->type_name(r_idx));
}

TEST(SerializeStructural, SerializesInvalidOpsAsQuestionMarks)
{
  StructuralType weird;
  weird.integer_ops.insert({ static_cast<trex::IntegerOp>(255), 1 });
  weird.boolean_ops.insert({ static_cast<trex::BooleanOp>(255), 1 });
  weird.float_ops.insert({ static_cast<trex::FloatOp>(255), 1 });
  trex::Container<StructuralType> types;
  const Index idx = types.insert(weird);
  std::map<ExternalVariable, Index> varmap;
  varmap.emplace(ExternalVariable("v"), idx);
  SerializableStructuralTypes<ExternalVariable> st(std::move(varmap), IndexMap<std::string>(),
                                                   std::move(types));
  const std::string text = st.serialize();
  EXPECT_NE(text.find("?_1"), std::string::npos);
}

TEST(SerializeStructural, ValidatesCustomTypeNames)
{
  auto make = [](const std::string &name) {
    trex::Container<StructuralType> types;
    const Index idx = types.insert(StructuralType{});
    std::map<ExternalVariable, Index> varmap;
    varmap.emplace(ExternalVariable("v"), idx);
    IndexMap<std::string> names;
    names.insert(idx, name);
    return SerializableStructuralTypes<ExternalVariable>(
        std::move(varmap), std::move(names), std::move(types));
  };
  const auto valid = make("custom");
  EXPECT_EQ(valid.type_name(*valid.index_of_type_for(ExternalVariable("v"))), "custom");
  EXPECT_THROW(make("__tbad"), trex::InvariantError);
  EXPECT_THROW(make("has space"), trex::InvariantError);
  EXPECT_THROW(make("has\nnewline"), trex::InvariantError);
  EXPECT_THROW(make("has\ttab"), trex::InvariantError);
}

TEST(SerializeStructural, RejectsMalformedTextAndFields)
{
  auto parse = [](const std::string &text) {
    return trex::parse_serializable_structural_types<ExternalVariable>(text, parse_fn());
  };
  auto bad = [&](const std::string &text) {
    SCOPED_TRACE(text);
    EXPECT_ANY_THROW(parse(text));
  };

  bad("");
  bad("BAD_HEADER\n");
  bad("VAR_MAP\nno_tab_prefix\n\nSTRUCTURAL_TYPES\n");
  bad("VAR_MAP\n\tvar_without_type\n\nSTRUCTURAL_TYPES\n");
  const auto empty = parse("VAR_MAP\n\nSTRUCTURAL_TYPES\n");
  ASSERT_TRUE(empty.has_value());
  EXPECT_TRUE(empty->varmap().empty());
  EXPECT_EQ(empty->serialize(), std::string("VAR_MAP\n\nSTRUCTURAL_TYPES\n"));
  const auto with_warning = parse("[WARN] ignored\nVAR_MAP\n\nSTRUCTURAL_TYPES\n");
  ASSERT_TRUE(with_warning.has_value());
  EXPECT_EQ(with_warning->serialize(), std::string("VAR_MAP\n\nSTRUCTURAL_TYPES\n"));
  bad("VAR_MAP\n");
  bad("VAR_MAP\n\nWRONG_TYPES\n");
  bad("VAR_MAP\n\nSTRUCTURAL_TYPES\nno_type_prefix\n");
  bad("VAR_MAP\n\nSTRUCTURAL_TYPES\n\tt0\n\t\tUNKNOWN_FIELD\t1\n");
  bad("VAR_MAP\n\nSTRUCTURAL_TYPES\n\tt0\n\t\tCOPY_SIZES\t{notanumber}\n");
  bad("VAR_MAP\n\nSTRUCTURAL_TYPES\n\tt0\n\t\tINTEGER_OPS\t{Add}\n");
  bad("VAR_MAP\n\nSTRUCTURAL_TYPES\n\tt0\n\t\tINTEGER_OPS\t{NoSuchOp_4}\n");
  bad("VAR_MAP\n\nSTRUCTURAL_TYPES\n\tt0\n\t\tBOOLEAN_OPS\t{And}\n");
  bad("VAR_MAP\n\nSTRUCTURAL_TYPES\n\tt0\n\t\tBOOLEAN_OPS\t{NoSuchOp_1}\n");
  bad("VAR_MAP\n\nSTRUCTURAL_TYPES\n\tt0\n\t\tFLOAT_OPS\t{Add}\n");
  bad("VAR_MAP\n\nSTRUCTURAL_TYPES\n\tt0\n\t\tFLOAT_OPS\t{NoSuchOp_4}\n");
  bad("VAR_MAP\n\nSTRUCTURAL_TYPES\n\tt0\n\t\tCOLOCATED_STRUCT_FIELDS\t4\n");
  bad("VAR_MAP\n\nSTRUCTURAL_TYPES\n\tt0\n\t\tCOLOCATED_STRUCT_FIELDS\t4\tt1\n"
      "\t\tCOLOCATED_STRUCT_FIELDS\t4\tt1\n");
  bad("VAR_MAP\n\nSTRUCTURAL_TYPES\n\tt0\n\t\tUPPER_BOUND_SIZE\t8\n\tt1\n");
  bad("VAR_MAP\n\nSTRUCTURAL_TYPES\n\tt0\n\t\tUPPER_BOUND_SIZE\tbad\n");
}
