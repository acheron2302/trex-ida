#include "stl_id_detail.hpp"

#include <set>
#include <string>

namespace trex::interproc::detail {

// ------------------------------------------------------------------ method 4:
// hexrays
namespace {

bool is_hexrays_container(const std::string &c) {
  static const std::set<std::string> known = {
      "vector",
      "basic_string",
      "string",
      "wstring",
      "map",
      "multimap",
      "set",
      "multiset",
      "list",
      "deque",
      "unordered_map",
      "unordered_set",
      "unordered_multimap",
      "unordered_multiset",
      "shared_ptr",
      "unique_ptr",
      "optional",
      "variant",
      "function",
      "array",
      "pair",
      "tuple",
      "_Hash",
      "_Tree",
      "_String_val",
      "_Vector_val",
      "_List_val",
      "_Deque_val",
      "_Variant_base",
      "_Variant_storage_",
      "_Compressed_pair",
      "_Ptr_base",
      "_Func_impl_no_alloc",
      "_Func_base",
      "_Alloc_construct_ptr",
      "_Alloc_temporary2",
      "_Tuple_val",
      "_Uninitialized_backout",
      "_Ref_count_obj2",
      "_Ref_count_base",
      "_Iterator_base12",
      "_Container_base12",
      "_List_node",
      "_Tree_node",
      "_List_node_base",
      "_List_unchecked_iterator",
      "_List_const_iterator",
      "_List_iterator",
      "_Tree_iterator",
      "_Tree_unchecked_const_iterator",
      "_Deque_unchecked_iterator",
      "_Deque_unchecked_const_iterator",
      "_Vector_const_iterator",
      "_Vector_iterator",
  };
  return known.count(c) != 0;
}

}  // namespace

StlCandidateRows method_hexrays(StlMethodContext &ctx) {
  StlCandidateRows out;
  for (size_t i = 0; i < ctx.features.size(); ++i) {
    const StlFuncFeatures &f = ctx.features[i];
    // Hex-Rays types on a library-named function come from IDA's FLIRT
    // prototype, which can be the wrong ICF alias; do not feed that back as
    // independent container evidence.
    if (f.is_libfunc) continue;
    std::string container;
    if (!f.arg_types.empty()) {
      const std::string c = stl_container_from_type(f.arg_types[0]);
      if (is_hexrays_container(c)) container = c;
    }
    if (container.empty() && f.arg_types.empty()) {
      for (const std::string &t : f.local_types) {
        const std::string c = stl_container_from_type(t);
        if (is_hexrays_container(c)) {
          container = c;
          break;
        }
      }
    }
    if (container.empty()) continue;
    StlIdCandidate c;
    c.containers.push_back(container);
    c.confidence = 0.7;
    c.evidence = "hex-rays container type";
    out.emplace_back(i, std::move(c));
  }
  return out;
}

}  // namespace trex::interproc::detail
