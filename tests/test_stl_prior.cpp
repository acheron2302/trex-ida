// Unit tests for the MSVC standard-library prior (`src/analysis/stl_prior.cpp`).
//
// The layouts are library facts; what the tests pin is (a) that the recogniser only fires on real
// standard-library members, and (b) that the layout table matches what the compiler emitted (the
// offsets are cross-checked against the PDB ground truth in `tests/bench/stl_probe/results`).

#include <gtest/gtest.h>

#include <string>
#include <vector>

#include <analysis/stl_prior.hpp>

namespace
{
using namespace trex::interproc;
}

TEST(StlPrior, stl_recognises_a_mangled_vector_member)
{
  const StlRecognition r = recognise_stl_callee("?size@?$vector@H@std@@QEBA_KXZ");
  ASSERT_TRUE(r.matched);
  ASSERT_EQ(r.container, std::string("vector"));
  ASSERT_EQ(r.element, std::string("H"));
  ASSERT_EQ(r.element_size, (uint32_t)4);
  ASSERT_TRUE(!r.element_is_pointer);
  ASSERT_TRUE(r.layout != nullptr);
  if (r.layout != nullptr)
    ASSERT_EQ(r.layout->size, (uint32_t)24);
}

TEST(StlPrior, stl_recognises_a_mangled_map_member)
{
  const StlRecognition r = recognise_stl_callee("?insert@?$map@HH@std@@QEAA?AU?$pair@V?$_Tree_iterator@V?$_Tree_val@U?$pair@$$CBHH@std@@@std@@@std@@@std@@0@$$CBH@Z");
  ASSERT_TRUE(r.matched);
  ASSERT_EQ(r.container, std::string("map"));
  ASSERT_TRUE(r.layout != nullptr);
  if (r.layout != nullptr)
    ASSERT_EQ(r.layout->size, (uint32_t)16);
}

TEST(StlPrior, stl_recognises_a_pointer_element)
{
  const StlRecognition r = recognise_stl_callee("?push_back@?$vector@PEAVFoo@@@std@@QEAAXAEBVFoo@@@Z");
  ASSERT_TRUE(r.matched);
  ASSERT_EQ(r.container, std::string("vector"));
  ASSERT_TRUE(r.element_is_pointer);
  ASSERT_EQ(r.element_size, (uint32_t)8);
}

TEST(StlPrior, stl_recognises_a_demangled_member)
{
  const StlRecognition r = recognise_stl_callee("std::basic_string<char,std::char_traits<char>,std::allocator<char>>::size");
  ASSERT_TRUE(r.matched);
  ASSERT_EQ(r.container, std::string("basic_string"));
  ASSERT_TRUE(r.layout != nullptr);
  if (r.layout != nullptr)
    ASSERT_EQ(r.layout->size, (uint32_t)32);
}

TEST(StlPrior, stl_does_not_fire_on_anything_else)
{
  ASSERT_TRUE(!recognise_stl_callee("").matched);
  ASSERT_TRUE(!recognise_stl_callee("sub_140001000").matched);
  ASSERT_TRUE(!recognise_stl_callee("main").matched);
  // A user template that merely shares the name, in another namespace.
  ASSERT_TRUE(!recognise_stl_callee("?size@?$vector@H@mylib@@QEBA_KXZ").matched);
  // A member of a class that is not a known container.
  ASSERT_TRUE(!recognise_stl_callee("?size@?$MyContainer@H@std@@QEBA_KXZ").matched);
}

TEST(StlPrior, stl_recognises_a_constructor_and_destructor)
{
  // A constructor or destructor names its class right after `??0`/`??1`, which is the same object
  // the prior is about.
  ASSERT_TRUE(recognise_stl_callee("j_??1?$vector@HV?$allocator@H@std@@@std@@QEAA@XZ").matched);
  ASSERT_TRUE(recognise_stl_callee("j_??0?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QEAA@QEBD@Z").matched);
  ASSERT_TRUE(recognise_stl_callee("j_??0?$map@HHU?$less@H@std@@V?$allocator@U?$pair@$$CBHH@std@@@2@@std@@QEAA@XZ").matched);
}

TEST(StlPrior, stl_rejects_helpers_whose_this_is_not_the_container)
{
  // Measured on the STL corpus: MSVC's own helpers take a guard, an eraser or a lambda as argument
  // 0, and a container appears in their name only as a template argument.
  ASSERT_TRUE(!recognise_stl_callee(
            "j_??1?$_Tidy_guard@V?$deque@HV?$allocator@H@std@@@std@@@std@@QEAA@XZ").matched);
  ASSERT_TRUE(!recognise_stl_callee(
            "j_??1_Simple_reallocation_guard@?$vector@HV?$allocator@H@std@@@std@@QEAA@XZ").matched);
  ASSERT_TRUE(!recognise_stl_callee(
            "j_??0_Range_eraser@?$_Hash@V?$_Umap_traits@HHV?$_Uhash_compare@HU?$hash@H@std@@"
            "U?$equal_to@H@2@@std@@V?$allocator@U?$pair@$$CBHH@std@@@2@$0A@@std@@@std@@QEAA@AEAV"
            "?$list@U?$pair@$$CBHH@std@@V?$allocator@U?$pair@$$CBHH@std@@@2@@2@QEAU?$_List_node@"
            "U?$pair@$$CBHH@std@@PEAX@2@@Z").matched);
  ASSERT_TRUE(!recognise_stl_callee(
            "j_??R<lambda_1>@?1??append@?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@"
            "std@@QEAAAEAV23@QEBD_K@Z@QEBA@QEAD0101@Z").matched);
  // A function template has no implicit `this`.
  ASSERT_TRUE(!recognise_stl_callee(
            "??$_Construct_n@PEBHPEBH@?$vector@HV?$allocator@H@std@@@std@@AEAAX_K$$QEAPEBH1@Z").matched);
  // A container in a user namespace whose arguments merely mention `std`.
  ASSERT_TRUE(!recognise_stl_callee("?size@?$vector@HV?$allocator@H@std@@@mylib@@QEBA_KXZ").matched);
  // A demangled helper: the container is inside a guard's template arguments, not the scope.
  ASSERT_TRUE(!recognise_stl_callee("std::_Tidy_guard<std::vector<int,std::allocator<int>>>::~_Tidy_guard").matched);
}

TEST(StlPrior, stl_layouts_match_the_compiler)
{
  // Offsets and sizes cross-checked against the PDB ground truth of MSVC 14.44 x64 objects.
  const StlLayout *vector_layout = stl_layout("vector");
  ASSERT_TRUE(vector_layout != nullptr);
  if (vector_layout != nullptr)
  {
    ASSERT_EQ(vector_layout->fields.size(), (size_t)3);
    ASSERT_EQ(vector_layout->fields[0].offset, (uint32_t)0);
    ASSERT_EQ(vector_layout->fields[1].offset, (uint32_t)8);
    ASSERT_EQ(vector_layout->fields[2].offset, (uint32_t)16);
  }

  const StlLayout *string_layout = stl_layout("basic_string");
  ASSERT_TRUE(string_layout != nullptr);
  if (string_layout != nullptr)
  {
    ASSERT_EQ(string_layout->fields.size(), (size_t)3);
    ASSERT_EQ(string_layout->fields[0].size, (uint32_t)16); // the SSO buffer / pointer union
    ASSERT_EQ(string_layout->fields[1].offset, (uint32_t)16);
    ASSERT_EQ(string_layout->fields[2].offset, (uint32_t)24);
  }

  const StlLayout *deque_layout = stl_layout("deque");
  ASSERT_TRUE(deque_layout != nullptr);
  if (deque_layout != nullptr)
    ASSERT_EQ(deque_layout->fields.size(), (size_t)5);

  // The multi- variants share the layout of their singular form.
  ASSERT_TRUE(stl_layout("multimap") == stl_layout("map"));
  ASSERT_TRUE(stl_layout("unordered_set") == stl_layout("unordered_map"));
  ASSERT_TRUE(stl_layout("nope") == nullptr);
}

TEST(StlPrior, stl_every_layout_tiles_its_object)
{
  // A layout that does not tile its own size would let an observed access fall between members.
  // This is the property the Lean proof `layout_table_tiles` checks: contiguous, starting at 0,
  // and covering exactly the object's size.
  for (const StlLayout &layout : stl_layouts())
  {
    uint32_t covered = 0;
    uint32_t expected_offset = 0;
    for (const StlField &f : layout.fields)
    {
      ASSERT_EQ(f.offset, expected_offset);
      ASSERT_TRUE(f.offset + f.size <= layout.size);
      covered += f.size;
      expected_offset += f.size;
    }
    ASSERT_EQ(covered, layout.size);
  }
}
