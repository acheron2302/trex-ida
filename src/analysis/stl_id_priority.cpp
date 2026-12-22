#include "stl_id.hpp"
#include "stl_id_detail.hpp"

#include <string>
#include <vector>

namespace trex::interproc {

const char *stl_id_method_name(StlIdMethod method) {
  switch (method) {
    case StlIdMethod::Flirt:
      return "flirt";
    case StlIdMethod::ByteSignature:
      return "bytesig";
    case StlIdMethod::StringAnchor:
      return "string";
    case StlIdMethod::HexraysType:
      return "hexrays";
    case StlIdMethod::LayoutShape:
      return "layout";
    case StlIdMethod::CallGraph:
      return "callgraph";
    case StlIdMethod::Similarity:
      return "similarity";
    case StlIdMethod::Symbol:
      return "symbol";
    case StlIdMethod::Rtti:
      return "rtti";
    default:
      return "";
  }
}

bool stl_id_method_from_name(const std::string &name, StlIdMethod &method) {
  for (uint8_t i = 0; i < (uint8_t)StlIdMethod::Count; ++i) {
    const StlIdMethod m = (StlIdMethod)i;
    if (name == stl_id_method_name(m)) {
      method = m;
      return true;
    }
  }
  return false;
}

const std::vector<StlIdMethod> &default_stl_id_methods() {
  // Measured on the full benchmark (results/summary.md): each of these has
  // false_names == 0 on every eval binary, and emits only names whose member
  // precision is >= 0.90.
  static const std::vector<StlIdMethod> methods = {
      StlIdMethod::Flirt,        StlIdMethod::ByteSignature,
      StlIdMethod::StringAnchor, StlIdMethod::Symbol,
      StlIdMethod::CallGraph,    StlIdMethod::Similarity,
  };
  return methods;
}

namespace detail {

int method_priority(StlIdMethod m) {
  switch (m) {
    case StlIdMethod::Flirt:
      return 0;
    case StlIdMethod::ByteSignature:
      return 1;
    case StlIdMethod::Symbol:
      return 2;
    case StlIdMethod::Rtti:
      return 3;
    case StlIdMethod::StringAnchor:
      return 4;
    case StlIdMethod::HexraysType:
      return 5;
    case StlIdMethod::LayoutShape:
      return 6;
    case StlIdMethod::CallGraph:
      return 7;
    case StlIdMethod::Similarity:
      return 8;
    default:
      return 99;
  }
}

const std::vector<StlIdMethod> &execution_method_order() {
  static const std::vector<StlIdMethod> order = {
      StlIdMethod::Symbol,       StlIdMethod::Rtti,
      StlIdMethod::Flirt,        StlIdMethod::ByteSignature,
      StlIdMethod::StringAnchor, StlIdMethod::HexraysType,
      StlIdMethod::LayoutShape,  StlIdMethod::CallGraph,
      StlIdMethod::Similarity,
  };
  return order;
}

const std::vector<StlIdMethod> &fusion_method_order() {
  static const std::vector<StlIdMethod> order = {
      StlIdMethod::Flirt,        StlIdMethod::ByteSignature,
      StlIdMethod::Symbol,       StlIdMethod::Rtti,
      StlIdMethod::StringAnchor, StlIdMethod::HexraysType,
      StlIdMethod::LayoutShape,  StlIdMethod::CallGraph,
      StlIdMethod::Similarity,
  };
  return order;
}

const std::vector<StlIdMethod> &callgraph_seed_method_order() {
  static const std::vector<StlIdMethod> order = {
      StlIdMethod::Flirt,        StlIdMethod::ByteSignature,
      StlIdMethod::Symbol,       StlIdMethod::Rtti,
      StlIdMethod::StringAnchor, StlIdMethod::HexraysType,
      StlIdMethod::LayoutShape,
  };
  return order;
}

}  // namespace detail

}  // namespace trex::interproc
