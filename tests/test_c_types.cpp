// Unit tests for c_types.cpp: builtins, CType operations, update_structural, and CTypes.

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <trex/c_types.hpp>
#include <trex/error.hpp>
#include <trex/inference_config.hpp>
#include <trex/structural.hpp>

namespace {

using trex::BuiltIn;
using trex::CType;
using trex::Index;
using trex::STypes;
using trex::StructuralType;
using trex::unordered::UnorderedSet;

struct ConfigGuard
{
  trex::InferenceConfig saved;
  ConfigGuard() : saved(trex::config()) {}
  ~ConfigGuard() { trex::config() = saved; }
};

bool run_update(const CType &ctype, const std::string &name, STypes &stypes,
                std::initializer_list<const char *> completed_names)
{
  UnorderedSet<std::string> completed;
  for ( const char *s : completed_names )
    completed.insert(std::string(s));
  bool ok = trex::update_structural(ctype, name, stypes, completed);
  if ( ok )
    completed.insert(name);
  return ok;
}

} // namespace

TEST(CTypes, BuiltinNamesAndInvalidVariants)
{
  const std::vector<BuiltIn> builtins = trex::all_builtins();
  EXPECT_EQ(builtins.size(), (size_t)25);
  std::set<std::string> debug_names;
  std::set<std::string> printable_names;
  for ( BuiltIn b : builtins )
  {
    const std::string dbg = trex::builtin_debug_name(b);
    const std::string printable = trex::builtin_to_printable(b);
    EXPECT_FALSE(dbg.empty());
    EXPECT_FALSE(printable.empty());
    debug_names.insert(dbg);
    printable_names.insert(printable);
  }
  EXPECT_EQ(debug_names.size(), builtins.size());
  EXPECT_EQ(printable_names.size(), builtins.size());
  EXPECT_EQ(trex::builtin_to_printable(BuiltIn::Int), "int32_t");
  EXPECT_EQ(trex::builtin_to_printable(BuiltIn::UInt128), "uint128_t");
  EXPECT_EQ(trex::builtin_to_printable(BuiltIn::Undefined), "undefined");
  EXPECT_THROW(trex::builtin_debug_name(static_cast<BuiltIn>(255)), trex::InvariantError);
  EXPECT_THROW(trex::builtin_to_printable(static_cast<BuiltIn>(255)), trex::InvariantError);
}

TEST(CTypes, CTypeConstructorsEqualityAndOrdering)
{
  const std::vector<CType> types = {
    CType::make_builtin(BuiltIn::Int),
    CType::make_union({ "a", "b" }),
    CType::make_struct({ { 0, "a" }, { 4, "b" } }),
    CType::make_typedef("a"),
    CType::make_pointer(8, "a"),
    CType::make_enum(4, { 0, 1 }),
    CType::make_fixed_array("a", 4, 2),
    CType::make_unsized_array("a"),
    CType::make_code(),
  };
  for ( size_t i = 0; i < types.size(); ++i )
  {
    EXPECT_TRUE(types[i] == types[i]);
    EXPECT_FALSE(types[i] < types[i]);
    for ( size_t j = 0; j < types.size(); ++j )
    {
      if ( i == j )
        continue;
      EXPECT_FALSE(types[i] == types[j]);
      EXPECT_EQ(types[i] < types[j], i < j);
    }
  }

  // Every payload field participates in equality and ordering.
  EXPECT_TRUE(CType::make_builtin(BuiltIn::Int) < CType::make_builtin(BuiltIn::Uint));
  EXPECT_TRUE(CType::make_union({ "a" }) < CType::make_union({ "b" }));
  EXPECT_TRUE(CType::make_struct({ { 0, "a" } }) < CType::make_struct({ { 4, "a" } }));
  EXPECT_TRUE(CType::make_typedef("a") < CType::make_typedef("b"));
  EXPECT_TRUE(CType::make_pointer(4, "a") < CType::make_pointer(8, "a"));
  EXPECT_TRUE(CType::make_pointer(8, "a") < CType::make_pointer(8, "b"));
  EXPECT_TRUE(CType::make_enum(4, { 1 }) < CType::make_enum(8, { 1 }));
  EXPECT_TRUE(CType::make_enum(4, { 1 }) < CType::make_enum(4, { 2 }));
  EXPECT_TRUE(CType::make_fixed_array("a", 4, 2) < CType::make_fixed_array("b", 4, 2));
  EXPECT_TRUE(CType::make_fixed_array("a", 4, 2) < CType::make_fixed_array("a", 8, 2));
  EXPECT_TRUE(CType::make_fixed_array("a", 4, 2) < CType::make_fixed_array("a", 4, 3));
  EXPECT_TRUE(CType::make_unsized_array("a") < CType::make_unsized_array("b"));
}

TEST(CTypes, UndefinedPaddingHelpers)
{
  EXPECT_TRUE(trex::is_undefined_padding(trex::get_undefined_padding()));
  StructuralType not_padding = trex::get_undefined_padding();
  not_padding.zero_comparable = true;
  EXPECT_FALSE(trex::is_undefined_padding(not_padding));
  StructuralType other = trex::get_undefined_padding();
  other.copy_sizes.insert(1);
  EXPECT_FALSE(trex::is_undefined_padding(other));
  EXPECT_EQ(trex::get_undefined_padding().upper_bound_size, std::optional<size_t>(1));
}

TEST(CTypes, UpdateStructuralHandlesAllCTypeKinds)
{
  ConfigGuard guard;
  STypes st;

  // Builtins: every variant, plus both optional nonlinear-op configurations.
  for ( BuiltIn b : trex::all_builtins() )
  {
    const std::string name = trex::builtin_debug_name(b);
    EXPECT_TRUE(trex::update_structural(CType::make_builtin(b), name, st, {}));
  }
  trex::config().signed_integers_support_all_integer_ops = true;
  trex::config().additionally_include_next_size_nonlinear_ops_for_integers = true;
  {
    STypes st2;
    EXPECT_TRUE(trex::update_structural(CType::make_builtin(BuiltIn::Int), "I", st2, {}));
    EXPECT_TRUE(trex::update_structural(CType::make_builtin(BuiltIn::Uint), "U", st2, {}));
    const StructuralType &ri = st2.types[*st2.type_map.get("I")];
    const StructuralType &ru = st2.types[*st2.type_map.get("U")];
    EXPECT_TRUE(ri.integer_ops.count({ trex::IntegerOp::UDiv, 8 }));
    EXPECT_TRUE(ru.integer_ops.count({ trex::IntegerOp::UDiv, 8 }));
  }
  trex::config().signed_integers_support_all_integer_ops = false;
  trex::config().additionally_include_next_size_nonlinear_ops_for_integers = false;

  // Union: requires all members, then joins them.
  EXPECT_FALSE(run_update(CType::make_union({ "Int0", "Int1" }), "U", st, {}));
  EXPECT_TRUE(run_update(CType::make_builtin(BuiltIn::Int), "Int0", st, {}));
  EXPECT_TRUE(run_update(CType::make_builtin(BuiltIn::Uint), "Int1", st, {}));
  EXPECT_TRUE(run_update(CType::make_union({ "Int0", "Int1" }), "U", st, { "Int0", "Int1" }));
  EXPECT_TRUE(st.types[*st.type_map.get("U")].upper_bound_size.has_value());

  // TypeDef: deferred until target completed, then early returns true.
  EXPECT_FALSE(run_update(CType::make_typedef("Int0"), "Alias", st, {}));
  EXPECT_TRUE(run_update(CType::make_typedef("Int0"), "Alias", st, { "Int0" }));

  // Struct: empty, all-padding, normal, and deferred-unknown-head cases.
  EXPECT_TRUE(run_update(CType::make_struct({}), "EmptyStruct", st, {}));
  EXPECT_EQ(st.types[*st.type_map.get("EmptyStruct")].upper_bound_size,
            std::optional<size_t>(0));
  EXPECT_TRUE(run_update(CType::make_builtin(BuiltIn::Undefined), "Pad", st, {}));
  EXPECT_TRUE(run_update(CType::make_struct({ { 0, "Pad" }, { 1, "Pad" }, { 3, "Pad" } }),
                         "PaddingStruct", st, { "Pad" }));
  EXPECT_EQ(st.types[*st.type_map.get("PaddingStruct")].upper_bound_size,
            std::optional<size_t>(4));
  EXPECT_TRUE(run_update(CType::make_struct({ { 0, "Pad" }, { 4, "Int0" }, { 8, "Int1" } }),
                         "RealStruct", st, { "Pad", "Int0", "Int1" }));
  const Index real_struct = *st.type_map.get("RealStruct");
  ASSERT_TRUE(st.types[real_struct].colocated_struct_fields.count(8));
  EXPECT_FALSE(st.types[real_struct].colocated_struct_fields.count(4) == 0);
  EXPECT_TRUE(run_update(CType::make_struct({ { 0, "Int0" } }), "FieldAtZero", st, { "Int0" }));
  EXPECT_TRUE(run_update(CType::make_struct({ { 0, "Int0" }, { 0, "Int1" } }),
                         "ZeroField", st, { "Int0", "Int1" }));

  // Struct whose head has no observed size -> deferred.
  {
    const Index unknown = st.types.insert(StructuralType{});
    st.type_map.insert("UnknownSize", unknown);
    EXPECT_FALSE(run_update(CType::make_struct({ { 0, "UnknownSize" } }), "DeferredStruct",
                            st, { "UnknownSize" }));
  }

  // Fixed-size arrays: zero count, normal count, and deferred/unbootstrapped element.
  EXPECT_FALSE(run_update(CType::make_fixed_array("Int0", 4, 2), "Arr", st, {}));
  EXPECT_TRUE(run_update(CType::make_fixed_array("Int0", 4, 0), "ZeroArr", st, { "Int0" }));
  EXPECT_EQ(st.types[*st.type_map.get("ZeroArr")].upper_bound_size, std::optional<size_t>(0));
  EXPECT_TRUE(run_update(CType::make_fixed_array("Int0", 4, 3), "Arr", st, { "Int0" }));
  const Index arr = *st.type_map.get("Arr");
  EXPECT_TRUE(st.types[arr].colocated_struct_fields.count(4));
  EXPECT_TRUE(st.types[arr].colocated_struct_fields.count(8));

  // Unsized arrays are explicitly unimplemented.
  EXPECT_THROW(run_update(CType::make_unsized_array("Int0"), "Unsized", st, { "Int0" }),
               trex::InvariantError);

  // Enums: with and without zero.
  EXPECT_TRUE(run_update(CType::make_enum(4, { 1, 2 }), "EnumNoZero", st, {}));
  EXPECT_FALSE(st.types[*st.type_map.get("EnumNoZero")].zero_comparable);
  EXPECT_TRUE(run_update(CType::make_enum(4, { 0, 2 }), "EnumZero", st, {}));
  EXPECT_TRUE(st.types[*st.type_map.get("EnumZero")].zero_comparable);
  EXPECT_TRUE(st.types[*st.type_map.get("EnumZero")].integer_ops.count(
      { trex::IntegerOp::Eq, 1 }));

  // Pointers: target not yet known -> deferred; known -> pointer_to set.
  EXPECT_FALSE(run_update(CType::make_pointer(8, "MissingTarget"), "Ptr", st, {}));
  EXPECT_TRUE(run_update(CType::make_pointer(8, "Int0"), "Ptr", st, { "Int0" }));
  EXPECT_TRUE(st.types[*st.type_map.get("Ptr")].pointer_to.has_value());

  // Code.
  EXPECT_TRUE(run_update(CType::make_code(), "Code", st, {}));
  EXPECT_TRUE(st.types[*st.type_map.get("Code")].observed_code);
}

TEST(CTypes, ToStructuralResolvesDependencyOrderIncludingRepeatedPostponement)
{
  ConfigGuard guard;
  trex::CTypes types;
  types.ctypes.insert("A", CType::make_struct({ { 0, "B" }, { 4, "C" } }));
  types.ctypes.insert("B", CType::make_union({ "C" }));
  types.ctypes.insert("C", CType::make_builtin(BuiltIn::Int));
  types.ctypes.insert("D", CType::make_pointer(8, "C"));
  types.ctypes.insert("E", CType::make_enum(4, { 0 }));
  types.ctypes.insert("F", CType::make_fixed_array("C", 4, 2));
  types.ctypes.insert("G", CType::make_typedef("C"));
  types.ctypes.insert("H", CType::make_code());
  const STypes st = types.to_structural();
  EXPECT_TRUE(st.type_map.contains_key("A"));
  EXPECT_TRUE(st.type_map.contains_key("B"));
  EXPECT_TRUE(st.type_map.contains_key("C"));
  EXPECT_TRUE(st.type_map.contains_key("D"));
  EXPECT_TRUE(st.type_map.contains_key("E"));
  EXPECT_TRUE(st.type_map.contains_key("F"));
  EXPECT_TRUE(st.type_map.contains_key("G"));
  EXPECT_TRUE(st.type_map.contains_key("H"));
  EXPECT_TRUE(st.types[*st.type_map.get("D")].pointer_to.has_value());
  EXPECT_TRUE(st.types[*st.type_map.get("H")].observed_code);

  trex::CTypes broken;
  broken.ctypes.insert("P", CType::make_pointer(8, "Missing"));
  EXPECT_THROW(broken.to_structural(), trex::InvariantError);
}

TEST(CTypes, PrimitiveTablesAndHelperMaps)
{
  ConfigGuard guard;
  const auto prim = trex::c_types::structural_types_for_all_primitive_c_types();
  EXPECT_EQ(prim.first.size(), prim.second.size());
  EXPECT_FALSE(prim.first.empty());
  EXPECT_FALSE(trex::c_types::undefineds_to_integers_map().empty());
  EXPECT_FALSE(trex::c_types::signed_unsigned_collapse_target().empty());
  EXPECT_FALSE(trex::c_types::sign_normalized_c_primitives().empty());
  trex::config().allow_type_rounding_based_on_upper_bound_size = false;
  const auto prim2 = trex::c_types::structural_types_for_all_primitive_c_types();
  EXPECT_EQ(prim2.first.size(), prim2.second.size());
}
