// Unit tests for symbol-free STL function recognition
// (src/analysis/stl_id_*.cpp).
//
// Covers the name parser, the reference-DB TSV round trip, every method's
// positive/negative behaviour (bytesig, string anchor, thunk inheritance,
// container propagation, elimination, similarity) and the fusion rules
// (priority, no override, precision gate).

#include "harness.hpp"

#include <cstdio>
#include <fstream>
#include <map>
#include <string>
#include <vector>

#include <analysis/stl_id.hpp>
#include <analysis/stl_id_detail.hpp>

namespace {
using namespace trex::interproc;

const char *kVectorSize = "?size@?$vector@H@std@@QEBA_KXZ";
const char *kVectorPush = "?push_back@?$vector@H@std@@QEAAXAEBH@Z";
const char *kVectorAt = "?at@?$vector@H@std@@QEBAAEBH_K@Z";
const char *kMapSize = "?size@?$map@HH@std@@QEBA_KXZ";

StlFuncFeatures make_feature(uint64_t ea, const std::string &name,
                             bool auto_name = true) {
  StlFuncFeatures f;
  f.ea = ea;
  f.name = name;
  f.auto_name = auto_name;
  return f;
}

StlFuncFeatures make_ref_feature(uint64_t ea, const std::string &name,
                                 uint32_t size,
                                 const std::vector<uint8_t> &bytes,
                                 const std::vector<uint8_t> &mask) {
  StlFuncFeatures f = make_feature(ea, name, false);
  f.size = size;
  f.bytes = bytes;
  f.mask = mask;
  return f;
}

bool write_text(const std::string &path, const std::string &text) {
  std::ofstream out(path, std::ios::binary);
  if (!out) return false;
  out.write(text.data(), (std::streamsize)text.size());
  return true;
}

/// Build a reference DB from reference-like features and load it into the
/// engine.
bool load_refs(StlIdEngine &engine, const std::string &tag,
               const std::vector<StlFuncFeatures> &ref_features) {
  const std::string path = "trex_stl_id_test_" + tag + ".tsv";
  if (!write_text(path, serialize_stl_db(ref_features))) return false;
  std::string err;
  const bool ok = engine.load_reference_db(path, err);
  std::remove(path.c_str());
  return ok;
}

const StlIdRow *find_row(const std::vector<StlIdRow> &rows, uint64_t ea,
                         const std::string &method) {
  for (const StlIdRow &r : rows) {
    if (r.ea == ea && r.method == method) return &r;
  }
  return nullptr;
}

StlIdRow run_single_method(StlIdMethod method,
                           std::vector<StlFuncFeatures> features,
                           std::vector<StlFuncFeatures> refs,
                           StlIdOptions options, const std::string &tag) {
  options.methods = {method};
  const uint64_t target_ea = features.empty() ? 0 : features.back().ea;
  StlIdEngine engine(std::move(features), StlDbFacts(), options);
  load_refs(engine, tag, refs);
  const std::vector<StlIdRow> rows = engine.run();
  for (const StlIdRow &r : rows) {
    if (r.method == "fused" && r.ea == target_ea) return r;
  }
  return StlIdRow();
}

}  // namespace

TEST(stl_id_parse_stl_name_rules) {
  const StlNameInfo v = parse_stl_name(kVectorPush);
  CHECK(v.is_stl);
  CHECK_EQ(v.container, std::string("vector"));
  CHECK_EQ(v.member, std::string("push_back"));
  CHECK_EQ(v.element, std::string("H"));
  CHECK(!v.element_is_pointer);

  const StlNameInfo bs = parse_stl_name(
      "??1?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QEAA@"
      "XZ");
  CHECK(bs.is_stl);
  CHECK_EQ(bs.container, std::string("basic_string"));
  CHECK_EQ(bs.member, std::string("dtor"));
  CHECK_EQ(bs.element, std::string("D"));

  const StlNameInfo nw = parse_stl_name("??2@YAPEAX_K@Z");
  CHECK(nw.is_stl);
  CHECK_EQ(nw.member, std::string("operator new"));

  const StlNameInfo imp =
      parse_stl_name("__imp_j_?size@?$vector@H@std@@QEBA_KXZ");
  CHECK(imp.is_stl);
  CHECK_EQ(imp.container, std::string("vector"));
  CHECK_EQ(imp.member, std::string("size"));

  const StlNameInfo j = parse_stl_name("j_?size@?$vector@H@std@@QEBA_KXZ");
  CHECK(j.is_stl);
  CHECK_EQ(j.container, std::string("vector"));

  const StlNameInfo dem = parse_stl_name("std::vector<int>::push_back");
  CHECK(dem.is_stl);
  CHECK_EQ(dem.container, std::string("vector"));
  CHECK_EQ(dem.member, std::string("push_back"));
  CHECK_EQ(dem.element, std::string("int"));

  const StlNameInfo nested = parse_stl_name(
      "??0?$_Alloc_construct_ptr@V?$allocator@U?$_List_node@U?$pair@$$CB_J_J@"
      "std@@"
      "PEAX@std@@@std@@@std@@QEAA@AEAV?$allocator@U?$_List_node@U?$pair@$$CB_J_"
      "J@"
      "std@@PEAX@std@@@1@@Z");
  CHECK(nested.is_stl);
  CHECK_EQ(nested.container, std::string("_Alloc_construct_ptr"));
  CHECK_EQ(nested.member, std::string("ctor"));

  const StlNameInfo free_tmpl = parse_stl_name(
      "??$_Deallocate_plain@V?$allocator@U_Container_proxy@std@@@std@@@std@@"
      "YAXAEAV?$"
      "allocator@U_Container_proxy@std@@@0@QEAU_Container_proxy@0@@Z");
  CHECK(free_tmpl.is_stl);
  CHECK_EQ(free_tmpl.container, std::string(""));
  CHECK_EQ(free_tmpl.member, std::string("_Deallocate_plain"));

  CHECK(!parse_stl_name("sub_140001000").is_stl);
  CHECK(!parse_stl_name("main").is_stl);
  CHECK(!parse_stl_name("?size@?$vector@H@mylib@@QEBA_KXZ").is_stl);
  CHECK(!parse_stl_name("").is_stl);

  CHECK_EQ(stl_container_from_type("std::vector<int> *"),
           std::string("vector"));
  CHECK_EQ(stl_container_from_type("const std::map<int,int> &"),
           std::string("map"));
  CHECK_EQ(stl_container_from_type("mystd::vector<int>"), std::string(""));
}

TEST(stl_id_db_tsv_round_trip) {
  StlFuncFeatures f = make_feature(0x140001234, kVectorPush, false);
  f.size = 4;
  f.bytes = {0x48, 0x8B, 0x01, 0xC3};
  f.mask = {1, 1, 0, 1};
  f.callees.push_back({0x140002000, "j_?size@?$vector@H@std@@QEBA_KXZ"});
  f.strings.push_back("vector too long");
  f.strings.push_back("tab\there|pipe\nnewline");
  f.arg_types.push_back("std::vector<int> *");
  f.local_types.push_back("int");
  f.arg0_offsets = {0, 8, 16};
  f.alloc_sizes = {24};
  f.arg0_forward = {0x140002000};
  f.vtable_writes = {0x140003000};
  f.vtable_reads = {0x140003008};
  f.data_refs = {0x140004000};
  f.arg_count = 2;
  f.ret_width = 8;
  f.thunk_like = false;

  const std::string text = serialize_stl_db({f});
  std::vector<StlRefRow> rows;
  std::string err;
  CHECK(parse_stl_db(text, rows, err));
  CHECK_EQ(rows.size(), (size_t)1);
  const StlRefRow &r = rows[0];
  CHECK_EQ(r.ea, (uint64_t)0x140001234);
  CHECK_EQ(r.name, std::string(kVectorPush));
  CHECK(!r.auto_name);
  CHECK_EQ(r.size, (uint32_t)4);
  CHECK_EQ(r.bytes.size(), (size_t)4);
  CHECK_EQ((int)r.mask[2], 0);
  CHECK_EQ((int)r.bytes[0], 0x48);
  CHECK(r.gt_stl);
  CHECK_EQ(r.gt_container, std::string("vector"));
  CHECK_EQ(r.gt_member, std::string("push_back"));
  CHECK_EQ(r.gt_element, std::string("H"));
  CHECK_EQ(r.strings.size(), (size_t)2);
  CHECK_EQ(r.strings[0], std::string("vector too long"));
  CHECK_EQ(r.strings[1], std::string("tab\there|pipe\nnewline"));
  CHECK_EQ(r.callees.size(), (size_t)1);
  CHECK_EQ(r.callees[0].ea, (uint64_t)0x140002000);
  CHECK_EQ(r.arg0_offsets.size(), (size_t)3);
  CHECK_EQ(r.arg0_offsets[2], (int64_t)16);
  CHECK_EQ(r.alloc_sizes.size(), (size_t)1);
  CHECK_EQ(r.alloc_sizes[0], (uint32_t)24);
  CHECK_EQ(r.arg_types[0], std::string("std::vector<int> *"));
  CHECK_EQ(r.arg0_forward.size(), (size_t)1);
  CHECK_EQ(r.vtable_writes[0], (uint64_t)0x140003000);
  CHECK_EQ(r.vtable_reads[0], (uint64_t)0x140003008);
  CHECK_EQ(r.data_refs[0], (uint64_t)0x140004000);
  CHECK_EQ(r.arg_count, (uint32_t)2);
  CHECK_EQ(r.ret_width, (uint32_t)8);

  // A malformed file is an error, not a partial parse.
  std::vector<StlRefRow> bad;
  std::string bad_err;
  CHECK(!parse_stl_db("ea\tname\n1\t2\n", bad, bad_err));
  CHECK(!bad_err.empty());
}

TEST(stl_id_bytesig_exact_and_wildcard) {
  const std::vector<uint8_t> bytes = {0x48, 0x8B, 0x01, 0xC3, 0x48, 0x89,
                                      0x5C, 0x24, 0x08, 0x48, 0x83, 0xC4,
                                      0x28, 0x5B, 0xC3, 0x90};
  const std::vector<uint8_t> ones(16, 1);
  StlFuncFeatures ref = make_ref_feature(0x1000, kVectorSize, 16, bytes, ones);
  StlFuncFeatures target = make_feature(0x2000, "sub_140002000");
  target.size = 16;
  target.bytes = bytes;
  target.mask = ones;

  StlIdRow fused = run_single_method(StlIdMethod::ByteSignature, {target},
                                     {ref}, StlIdOptions(), "bytesig_exact");
  CHECK_EQ(fused.name, std::string(kVectorSize));
  CHECK_EQ(fused.container, std::string("vector"));
  CHECK_EQ(fused.member, std::string("size"));
  CHECK(fused.applied);

  // Wildcard byte in the reference pattern: the target byte there is free.
  std::vector<uint8_t> wild_mask = ones;
  wild_mask[2] = 0;
  StlFuncFeatures ref_wild =
      make_ref_feature(0x1000, kVectorSize, 16, bytes, wild_mask);
  StlFuncFeatures target_wild = target;
  target_wild.bytes[2] = 0x77;
  StlIdRow fused_wild =
      run_single_method(StlIdMethod::ByteSignature, {target_wild}, {ref_wild},
                        StlIdOptions(), "bytesig_wild");
  CHECK_EQ(fused_wild.name, std::string(kVectorSize));

  // Very short bodies cannot be distinguished by bytes alone (precision-first).
  const std::vector<uint8_t> short_bytes = {0x33, 0xC0, 0xC3, 0x90};
  StlFuncFeatures short_ref =
      make_ref_feature(0x1000, kVectorSize, 4, short_bytes, {1, 1, 1, 1});
  StlFuncFeatures short_target = make_feature(0x2000, "sub_140002000");
  short_target.size = 4;
  short_target.bytes = short_bytes;
  short_target.mask = {1, 1, 1, 1};
  StlIdRow short_row =
      run_single_method(StlIdMethod::ByteSignature, {short_target}, {short_ref},
                        StlIdOptions(), "bytesig_short");
  CHECK(short_row.name.empty());
}

TEST(stl_id_bytesig_ambiguous_not_callee_disambiguated) {
  const std::vector<uint8_t> bytes = {0x33, 0xC0, 0xC3, 0x90, 0x48, 0x83,
                                      0xC4, 0x28, 0x5B, 0xC3, 0x90, 0xCC,
                                      0xCC, 0xCC, 0xCC, 0xCC};
  const std::vector<uint8_t> ones(16, 1);
  StlFuncFeatures ref1 = make_ref_feature(0x1000, kVectorSize, 16, bytes, ones);
  StlFuncFeatures ref2 = make_ref_feature(0x1100, kMapSize, 16, bytes, ones);
  StlFuncFeatures target = make_feature(0x2000, "sub_140002000");
  target.size = 16;
  target.bytes = bytes;
  target.mask = ones;

  StlIdRow fused =
      run_single_method(StlIdMethod::ByteSignature, {target}, {ref1, ref2},
                        StlIdOptions(), "bytesig_amb");
  CHECK(fused.name.empty());
  CHECK(!fused.applied);
  CHECK(fused.container.empty());

  // Callee names come from different naming universes between a reference dump
  // and a stripped binary, so they must not collapse an ambiguous signature
  // group into a single member.
  ref1.callees.push_back({0x3000, "j_?foo@?$vector@H@std@@QEAAXXZ"});
  ref2.callees.push_back({0x3100, "j_?bar@?$map@HH@std@@QEAAXXZ"});
  StlFuncFeatures target_c = target;
  target_c.callees.push_back({0x4000, "j_?bar@?$map@HH@std@@QEAAXXZ"});
  StlIdRow fused_c =
      run_single_method(StlIdMethod::ByteSignature, {target_c}, {ref1, ref2},
                        StlIdOptions(), "bytesig_callee");
  CHECK(fused_c.name.empty());
  CHECK(!fused_c.applied);
  CHECK(fused_c.container.empty());

  // One container with several members stays a container-level clue, not a
  // name.
  StlFuncFeatures ref_at = make_ref_feature(0x1200, kVectorAt, 16, bytes, ones);
  StlIdRow fused_same =
      run_single_method(StlIdMethod::ByteSignature, {target}, {ref1, ref_at},
                        StlIdOptions(), "bytesig_same_container");
  CHECK(fused_same.name.empty());
  CHECK(!fused_same.applied);
  CHECK_EQ(fused_same.container, std::string("vector"));
  CHECK_EQ(fused_same.member, std::string("at|size"));
}

TEST(stl_id_bytesig_structural_corroboration) {
  const std::vector<uint8_t> bytes = {0x48, 0x8B, 0x01, 0xC3, 0x48, 0x89,
                                      0x5C, 0x24, 0x08, 0x48, 0x83, 0xC4,
                                      0x28, 0x5B, 0xC3, 0x90};
  const std::vector<uint8_t> ones(16, 1);
  StlFuncFeatures ref = make_ref_feature(0x1000, kVectorSize, 16, bytes, ones);
  ref.callees.push_back({0x3000, "j_?foo@?$vector@H@std@@QEAAXXZ"});
  StlFuncFeatures target = make_feature(0x2000, "sub_140002000");
  target.size = 16;
  target.bytes = bytes;
  target.mask = ones;

  // No callee overlap and no structural evidence: the reference row is not
  // accepted.
  StlIdRow none = run_single_method(StlIdMethod::ByteSignature, {target}, {ref},
                                    StlIdOptions(), "bytesig_corrob_none");
  CHECK(none.name.empty());

  // Hex-Rays argument type names the reference container.
  StlFuncFeatures target_type = target;
  target_type.arg_types.push_back("std::vector<int> *");
  StlIdRow by_type =
      run_single_method(StlIdMethod::ByteSignature, {target_type}, {ref},
                        StlIdOptions(), "bytesig_corrob_type");
  CHECK_EQ(by_type.name, std::string(kVectorSize));
  CHECK_EQ(by_type.container, std::string("vector"));
  CHECK(by_type.applied);
  CHECK(by_type.evidence.find("corroborated: type") != std::string::npos);

  // A touched container layout field (vector::_Myfirst + 8 == _Mylast).
  StlFuncFeatures target_layout = target;
  target_layout.arg0_offsets.push_back(8);
  StlIdRow by_layout =
      run_single_method(StlIdMethod::ByteSignature, {target_layout}, {ref},
                        StlIdOptions(), "bytesig_corrob_layout");
  CHECK_EQ(by_layout.name, std::string(kVectorSize));
  CHECK(by_layout.evidence.find("corroborated: layout") != std::string::npos);

  // A shared string literal between the target and the reference row.
  ref.strings.push_back("vector too long");
  StlFuncFeatures target_string = target;
  target_string.strings.push_back("vector too long");
  StlIdRow by_string =
      run_single_method(StlIdMethod::ByteSignature, {target_string}, {ref},
                        StlIdOptions(), "bytesig_corrob_strings");
  CHECK_EQ(by_string.name, std::string(kVectorSize));
  CHECK(by_string.evidence.find("corroborated: strings") != std::string::npos);
}

TEST(stl_id_bytesig_max_mismatch) {
  const std::vector<uint8_t> ones(16, 1);
  std::vector<uint8_t> a(16, 0);
  std::vector<uint8_t> b(16, 0);
  for (int i = 0; i < 16; ++i) {
    a[(size_t)i] = (uint8_t)(i + 1);
    b[(size_t)i] = (uint8_t)(i + 1);
  }
  b[7] = 0xAA;
  StlFuncFeatures ref = make_ref_feature(0x1000, kVectorSize, 16, a, ones);
  StlFuncFeatures target = make_feature(0x2000, "sub_140002000");
  target.size = 16;
  target.bytes = b;
  target.mask = ones;

  StlIdRow strict = run_single_method(StlIdMethod::ByteSignature, {target},
                                      {ref}, StlIdOptions(), "bytesig_strict");
  CHECK(strict.name.empty());

  StlIdOptions fuzzy;
  fuzzy.max_mismatch = 1;
  StlIdRow loose = run_single_method(StlIdMethod::ByteSignature, {target},
                                     {ref}, fuzzy, "bytesig_fuzzy");
  CHECK_EQ(loose.name, std::string(kVectorSize));
}

TEST(stl_id_string_anchor_specific_and_ambiguous) {
  StlFuncFeatures ref = make_ref_feature(0x1000, kVectorPush, 8, {}, {});
  ref.strings.push_back("vector too long");

  // One container + one member: named.
  StlFuncFeatures target = make_feature(0x2000, "sub_140002000");
  target.strings.push_back("vector too long");
  StlIdRow fused = run_single_method(StlIdMethod::StringAnchor, {target}, {ref},
                                     StlIdOptions(), "string_specific");
  CHECK_EQ(fused.name, std::string(kVectorPush));
  CHECK_EQ(fused.container, std::string("vector"));
  CHECK_EQ(fused.member, std::string("push_back"));

  // One container + several members: container-level only.
  StlFuncFeatures ref2 = make_ref_feature(0x1100, kVectorAt, 8, {}, {});
  ref2.strings.push_back("vector too long");
  StlIdRow multi =
      run_single_method(StlIdMethod::StringAnchor, {target}, {ref, ref2},
                        StlIdOptions(), "string_multi");
  CHECK(multi.name.empty());
  CHECK_EQ(multi.container, std::string("vector"));
  CHECK(!multi.applied);

  // Several containers: ambiguous, no candidate name, ambiguity recorded in the
  // row.
  StlFuncFeatures amb = make_feature(0x2100, "sub_140002100");
  amb.strings.push_back("map/set too long");
  StlIdRow amb_fused = run_single_method(StlIdMethod::StringAnchor, {amb}, {},
                                         StlIdOptions(), "string_amb");
  CHECK(amb_fused.name.empty());
  CHECK(amb_fused.container.find("map") != std::string::npos);
  CHECK(amb_fused.container.find("set") != std::string::npos);
}

TEST(stl_id_thunk_inheritance) {
  StlFuncFeatures callee = make_feature(0x1000, kVectorSize, false);
  StlFuncFeatures thunk = make_feature(0x2000, "sub_140002000");
  thunk.thunk_like = true;
  thunk.callees.push_back({callee.ea, callee.name});

  StlIdRow fused = run_single_method(StlIdMethod::CallGraph, {callee, thunk},
                                     {}, StlIdOptions(), "thunk_one");
  CHECK_EQ(fused.name, std::string(kVectorSize));
  CHECK_EQ(fused.container, std::string("vector"));

  StlFuncFeatures callee2 = make_feature(0x1100, kMapSize, false);
  StlFuncFeatures thunk2 = make_feature(0x2100, "sub_140002100");
  thunk2.thunk_like = true;
  thunk2.callees.push_back({callee.ea, callee.name});
  thunk2.callees.push_back({callee2.ea, callee2.name});
  StlIdRow fused2 =
      run_single_method(StlIdMethod::CallGraph, {callee, callee2, thunk2}, {},
                        StlIdOptions(), "thunk_two");
  CHECK(fused2.name.empty());
  CHECK(fused2.container.empty());
}

TEST(stl_id_container_propagation) {
  StlFuncFeatures callee = make_feature(0x1000, kVectorPush, false);
  StlFuncFeatures user = make_feature(0x2000, "sub_140002000");
  user.arg0_forward.push_back(callee.ea);
  user.arg0_offsets.push_back(0);

  StlIdRow fused = run_single_method(StlIdMethod::CallGraph, {callee, user}, {},
                                     StlIdOptions(), "propagate");
  CHECK_EQ(fused.container, std::string("vector"));
  CHECK(fused.name.empty());
}

TEST(stl_id_elimination_unique_member) {
  StlFuncFeatures ref = make_ref_feature(0x1000, kVectorSize, 8, {}, {});
  ref.arg_count = 1;
  ref.ret_width = 8;
  ref.arg0_offsets = {0};

  StlFuncFeatures target = make_feature(0x2000, "sub_140002000");
  target.arg_count = 1;
  target.ret_width = 8;
  target.arg0_offsets = {0};
  target.local_types.push_back("std::vector<int> *");

  StlIdOptions options;
  options.methods = {StlIdMethod::HexraysType, StlIdMethod::CallGraph};
  StlIdEngine engine({target}, StlDbFacts(), options);
  load_refs(engine, "elim_unique", {ref});
  const std::vector<StlIdRow> rows = engine.run();
  const StlIdRow *fused = find_row(rows, target.ea, "fused");
  CHECK(fused != nullptr);
  if (fused != nullptr) {
    CHECK_EQ(fused->name, std::string(kVectorSize));
    CHECK_EQ(fused->container, std::string("vector"));
    CHECK_EQ(fused->member, std::string("size"));
    CHECK(fused->applied);
  }

  // Two matching members -> no name.
  StlFuncFeatures ref2 = make_ref_feature(0x1100, kVectorAt, 8, {}, {});
  ref2.arg_count = 1;
  ref2.ret_width = 8;
  ref2.arg0_offsets = {0};
  StlIdEngine engine2({target}, StlDbFacts(), options);
  load_refs(engine2, "elim_ambiguous", {ref, ref2});
  const std::vector<StlIdRow> rows2 = engine2.run();
  const StlIdRow *fused2 = find_row(rows2, target.ea, "fused");
  CHECK(fused2 != nullptr);
  if (fused2 != nullptr) CHECK(fused2->name.empty());
}

TEST(stl_id_similarity_threshold_and_margin) {
  StlFuncFeatures ref = make_ref_feature(0x1000, kVectorSize, 8, {}, {});
  ref.arg_count = 1;
  ref.ret_width = 8;
  ref.arg0_offsets = {0, 8};
  ref.strings.push_back("vector too long");
  ref.callees.push_back({0x3000, "j_?foo@?$vector@H@std@@QEAAXXZ"});

  StlFuncFeatures target = make_feature(0x2000, "sub_140002000");
  target.arg_count = 1;
  target.ret_width = 8;
  target.arg0_offsets = {0, 8};
  target.strings.push_back("vector too long");
  target.callees.push_back({0x4000, "j_?foo@?$vector@H@std@@QEAAXXZ"});

  StlIdRow fused = run_single_method(StlIdMethod::Similarity, {target}, {ref},
                                     StlIdOptions(), "sim_match");
  CHECK_EQ(fused.name, std::string(kVectorSize));
  CHECK(fused.confidence > 0.99);

  // A second, equally close row with a different (container, member) kills the
  // match via margin.
  StlFuncFeatures ref2 = make_ref_feature(0x1100, kMapSize, 8, {}, {});
  ref2.arg_count = 1;
  ref2.ret_width = 8;
  ref2.arg0_offsets = {0, 8};
  ref2.strings.push_back("vector too long");
  ref2.callees.push_back({0x3100, "j_?foo@?$vector@H@std@@QEAAXXZ"});
  StlIdRow ambiguous =
      run_single_method(StlIdMethod::Similarity, {target}, {ref, ref2},
                        StlIdOptions(), "sim_margin");
  CHECK(ambiguous.name.empty());

  // Distance above the threshold: rejected.
  StlFuncFeatures far = make_feature(0x2100, "sub_140002100");
  far.arg_count = 8;
  far.ret_width = 64;
  far.arg0_offsets = {24};
  far.strings.push_back("unrelated literal");
  StlIdRow far_row = run_single_method(StlIdMethod::Similarity, {far}, {ref},
                                       StlIdOptions(), "sim_far");
  CHECK(far_row.name.empty());
  StlIdOptions wide;
  wide.similarity_max_distance = 1.0;
  StlIdRow far_wide = run_single_method(StlIdMethod::Similarity, {far}, {ref},
                                        wide, "sim_wide");
  CHECK_EQ(far_wide.name, std::string(kVectorSize));
}

TEST(stl_id_fusion_priority_and_no_override) {
  // Symbol (priority 2) fixes vector::size; StringAnchor (priority 4) claims
  // vector::push_back.
  StlFuncFeatures ref = make_ref_feature(0x1000, kVectorPush, 8, {}, {});
  ref.strings.push_back("vector too long");

  StlFuncFeatures target = make_feature(0x2000, kVectorSize, false);
  target.strings.push_back("vector too long");

  StlIdOptions options;
  options.methods = {StlIdMethod::StringAnchor,
                     StlIdMethod::Symbol};  // reversed on purpose
  StlIdEngine engine({target}, StlDbFacts(), options);
  load_refs(engine, "fusion_priority", {ref});
  const std::vector<StlIdRow> rows = engine.run();
  const StlIdRow *fused = find_row(rows, target.ea, "fused");
  CHECK(fused != nullptr);
  if (fused != nullptr) {
    CHECK_EQ(fused->name, std::string(kVectorSize));
    CHECK_EQ(fused->member, std::string("size"));
    CHECK(!fused->applied);  // non-auto name is never renamed
  }
  CHECK_EQ(engine.stats().conflicts, (size_t)1);
  CHECK_EQ(engine.stats().log.size(), (size_t)1);
  if (engine.stats().log.size() == 1) {
    CHECK_EQ(engine.stats().log[0],
             std::string("stl_id: name conflict at 8192: kept ") + kVectorSize +
                 ", ignored " + kVectorPush + " from string");
  }

  // Per-method rows exist for both methods.
  CHECK(find_row(rows, target.ea, "symbol") != nullptr);
  CHECK(find_row(rows, target.ea, "string") != nullptr);

  // Same-name symbol/string agreement: no conflict, no log.
  StlFuncFeatures agree_target = make_feature(0x3000, kVectorPush, false);
  agree_target.strings.push_back("vector too long");
  StlIdEngine agree_engine({agree_target}, StlDbFacts(), options);
  load_refs(agree_engine, "fusion_agree", {ref});
  const std::vector<StlIdRow> agree_rows = agree_engine.run();
  const StlIdRow *agree_fused = find_row(agree_rows, agree_target.ea, "fused");
  CHECK(agree_fused != nullptr);
  if (agree_fused != nullptr)
    CHECK_EQ(agree_fused->name, std::string(kVectorPush));
  CHECK_EQ(agree_engine.stats().conflicts, (size_t)0);
  CHECK(agree_engine.stats().log.empty());
}

TEST(stl_id_precision_gate_non_stl_name_never_applied) {
  // A function with a non-auto, non-STL name must never be renamed by a lower
  // method.
  StlFuncFeatures ref = make_ref_feature(0x1000, kVectorPush, 8, {}, {});
  ref.strings.push_back("vector too long");
  StlFuncFeatures target = make_feature(0x2000, "user_wrapper", false);
  target.strings.push_back("vector too long");

  StlIdOptions options;
  options.methods = {StlIdMethod::StringAnchor};
  StlIdEngine engine({target}, StlDbFacts(), options);
  load_refs(engine, "precision_gate", {ref});
  const std::vector<StlIdRow> rows = engine.run();
  const StlIdRow *fused = find_row(rows, target.ea, "fused");
  CHECK(fused != nullptr);
  if (fused != nullptr) {
    CHECK(!fused->applied);
  }

  // Same signal on an auto-named function is applied.
  StlFuncFeatures stripped = make_feature(0x2100, "sub_140002100");
  stripped.strings.push_back("vector too long");
  StlIdEngine engine2({stripped}, StlDbFacts(), options);
  load_refs(engine2, "precision_gate_stripped", {ref});
  const std::vector<StlIdRow> rows2 = engine2.run();
  const StlIdRow *fused2 = find_row(rows2, stripped.ea, "fused");
  CHECK(fused2 != nullptr);
  if (fused2 != nullptr) {
    CHECK_EQ(fused2->name, std::string(kVectorPush));
    CHECK(fused2->applied);
  }
}

TEST(stl_id_report_row_order_and_fused_rows) {
  StlFuncFeatures ref = make_ref_feature(0x1000, kVectorPush, 8, {}, {});
  ref.strings.push_back("vector too long");
  StlFuncFeatures auto_target = make_feature(0x2000, "sub_140002000");
  auto_target.strings.push_back("vector too long");
  StlFuncFeatures named_target = make_feature(0x2100, kVectorSize, false);

  StlIdOptions options;
  options.methods = {StlIdMethod::StringAnchor, StlIdMethod::Symbol};
  StlIdEngine engine({auto_target, named_target}, StlDbFacts(), options);
  load_refs(engine, "row_order", {ref});
  const std::vector<StlIdRow> rows = engine.run();
  CHECK_EQ(rows.size(), (size_t)4);
  if (rows.size() != 4) return;

  CHECK_EQ(rows[0].ea, (uint64_t)0x2000);
  CHECK_EQ(rows[0].method, std::string("string"));
  CHECK_EQ(rows[0].name, std::string(kVectorPush));
  CHECK_EQ(rows[0].container, std::string("vector"));
  CHECK_EQ(rows[0].member, std::string("push_back"));
  CHECK_EQ(rows[0].element, std::string("H"));
  CHECK_EQ(rows[0].confidence, 0.95);
  CHECK_EQ(rows[0].evidence, std::string("string anchor: vector too long"));
  CHECK(!rows[0].applied);

  CHECK_EQ(rows[1].ea, (uint64_t)0x2100);
  CHECK_EQ(rows[1].method, std::string("symbol"));
  CHECK_EQ(rows[1].name, std::string(kVectorSize));
  CHECK_EQ(rows[1].container, std::string("vector"));
  CHECK_EQ(rows[1].member, std::string("size"));
  CHECK_EQ(rows[1].element, std::string("H"));
  CHECK_EQ(rows[1].confidence, 1.0);
  CHECK_EQ(rows[1].evidence, std::string("existing symbol"));
  CHECK(!rows[1].applied);

  CHECK_EQ(rows[2].ea, (uint64_t)0x2000);
  CHECK_EQ(rows[2].method, std::string("fused"));
  CHECK_EQ(rows[2].name, std::string(kVectorPush));
  CHECK_EQ(rows[2].container, std::string("vector"));
  CHECK_EQ(rows[2].member, std::string("push_back"));
  CHECK_EQ(rows[2].element, std::string("H"));
  CHECK_EQ(rows[2].confidence, 0.95);
  CHECK_EQ(rows[2].evidence, std::string("string anchor: vector too long"));
  CHECK(rows[2].applied);

  CHECK_EQ(rows[3].ea, (uint64_t)0x2100);
  CHECK_EQ(rows[3].method, std::string("fused"));
  CHECK_EQ(rows[3].name, std::string(kVectorSize));
  CHECK_EQ(rows[3].container, std::string("vector"));
  CHECK_EQ(rows[3].member, std::string("size"));
  CHECK_EQ(rows[3].element, std::string("H"));
  CHECK_EQ(rows[3].confidence, 1.0);
  CHECK_EQ(rows[3].evidence, std::string("existing symbol"));
  CHECK(!rows[3].applied);
}

TEST(stl_id_fusion_container_conflict) {
  StlFuncFeatures ref = make_ref_feature(0x1000, kVectorSize, 8, {}, {});
  StlFuncFeatures target = make_feature(0x2000, "sub_140002000");
  target.arg_types.push_back("std::vector<int> *");
  target.strings.push_back("map/set too long");

  StlIdOptions options;
  options.methods = {StlIdMethod::HexraysType, StlIdMethod::StringAnchor};
  StlIdEngine engine({target}, StlDbFacts(), options);
  load_refs(engine, "fusion_container_conflict", {ref});
  const std::vector<StlIdRow> rows = engine.run();
  const StlIdRow *hex = find_row(rows, target.ea, "hexrays");
  const StlIdRow *str = find_row(rows, target.ea, "string");
  const StlIdRow *fused = find_row(rows, target.ea, "fused");
  CHECK(hex != nullptr);
  CHECK(str != nullptr);
  CHECK(fused != nullptr);
  if (hex != nullptr) {
    CHECK_EQ(hex->container, std::string("vector"));
    CHECK_EQ(hex->confidence, 0.7);
  }
  if (str != nullptr) {
    CHECK_EQ(str->container, std::string("map|set"));
    CHECK_EQ(str->confidence, 0.5);
  }
  if (fused != nullptr) {
    CHECK(fused->name.empty());
    CHECK_EQ(fused->container, std::string("map|set"));
    CHECK_EQ(fused->evidence, std::string("container-level (unresolved)"));
    CHECK(!fused->applied);
  }
  CHECK_EQ(engine.stats().conflicts, (size_t)0);
  CHECK_EQ(engine.stats().log.size(), (size_t)1);
  if (engine.stats().log.size() == 1)
    CHECK_EQ(engine.stats().log[0],
             std::string("stl_id: container conflict at 8192 (hexrays)"));
}

TEST(stl_id_rtti_vtable_facts) {
  StlFuncFeatures target = make_feature(0x2000, "sub_140002000");
  target.vtable_reads.push_back(0x3000);
  StlDbFacts facts;
  facts.vtable_class[0x3000] = "vector";
  StlIdOptions options;
  options.methods = {StlIdMethod::Rtti};

  StlIdEngine engine({target}, facts, options);
  const std::vector<StlIdRow> rows = engine.run();
  const StlIdRow *rtti = find_row(rows, target.ea, "rtti");
  const StlIdRow *fused = find_row(rows, target.ea, "fused");
  CHECK(rtti != nullptr);
  CHECK(fused != nullptr);
  if (rtti != nullptr) {
    CHECK_EQ(rtti->container, std::string("vector"));
    CHECK_EQ(rtti->confidence, 0.7);
    CHECK_EQ(rtti->evidence, std::string("rtti vtable read"));
  }
  if (fused != nullptr) {
    CHECK_EQ(fused->container, std::string("vector"));
    CHECK_EQ(fused->method, std::string("fused"));
  }

  StlIdEngine empty_engine({target}, StlDbFacts(), options);
  const std::vector<StlIdRow> empty_rows = empty_engine.run();
  CHECK_EQ(empty_rows.size(), (size_t)1);
  if (empty_rows.size() == 1) {
    CHECK_EQ(empty_rows[0].method, std::string("fused"));
    CHECK_EQ(empty_rows[0].evidence, std::string("no candidate"));
  }
  const StlIdStats &empty_stats = empty_engine.stats();
  const auto unavailable = empty_stats.unavailable.find(StlIdMethod::Rtti);
  CHECK(unavailable != empty_stats.unavailable.end());
  if (unavailable != empty_stats.unavailable.end())
    CHECK_EQ(unavailable->second, (size_t)1);
  CHECK_EQ(empty_stats.log.size(), (size_t)1);
  if (empty_stats.log.size() == 1)
    CHECK_EQ(empty_stats.log[0],
             std::string(
                 "stl_id: method rtti unavailable (no RTTI structures found)"));
}

TEST(stl_id_similarity_tie_and_element_unverified) {
  const char *kVectorSizeM = "?size@?$vector@M@std@@QEBA_KXZ";
  auto make_sim_ref = [](uint64_t ea, const std::string &name) {
    StlFuncFeatures r = make_ref_feature(ea, name, 8, {}, {});
    r.arg_count = 1;
    r.ret_width = 8;
    r.arg0_offsets = {0, 8};
    r.strings.push_back("vector too long");
    return r;
  };
  StlFuncFeatures target = make_feature(0x2000, "sub_140002000");
  target.arg_count = 1;
  target.ret_width = 8;
  target.arg0_offsets = {0, 8};
  target.strings.push_back("vector too long");
  StlIdOptions options;
  options.methods = {StlIdMethod::Similarity};

  StlFuncFeatures ref_size = make_sim_ref(0x1000, kVectorSize);
  StlFuncFeatures ref_map = make_sim_ref(0x1100, kMapSize);
  StlIdEngine tie_engine({target}, StlDbFacts(), options);
  load_refs(tie_engine, "sim_tie", {ref_size, ref_map});
  const std::vector<StlIdRow> tie_rows = tie_engine.run();
  CHECK(find_row(tie_rows, target.ea, "similarity") == nullptr);
  const StlIdRow *tie_fused = find_row(tie_rows, target.ea, "fused");
  CHECK(tie_fused != nullptr);
  if (tie_fused != nullptr) CHECK(tie_fused->name.empty());

  StlFuncFeatures ref_m = make_sim_ref(0x1200, kVectorSizeM);
  StlIdEngine same_engine({target}, StlDbFacts(), options);
  load_refs(same_engine, "sim_same_group", {ref_size, ref_m});
  const std::vector<StlIdRow> rows = same_engine.run();
  CHECK_EQ(rows.size(), (size_t)2);
  const StlIdRow *sim = find_row(rows, target.ea, "similarity");
  const StlIdRow *fused = find_row(rows, target.ea, "fused");
  CHECK(sim != nullptr);
  CHECK(fused != nullptr);
  if (sim != nullptr) {
    CHECK_EQ(sim->name, std::string(kVectorSize));
    CHECK_EQ(sim->container, std::string("vector"));
    CHECK_EQ(sim->member, std::string("size"));
    CHECK_EQ(sim->element, std::string("H"));
    CHECK_EQ(sim->confidence, 1.0);
    CHECK(sim->evidence.find(" element-unverified") != std::string::npos);
    CHECK(!sim->applied);
  }
  if (fused != nullptr) {
    CHECK_EQ(fused->name, std::string(kVectorSize));
    CHECK_EQ(fused->element, std::string("H"));
    CHECK(fused->evidence.find(" element-unverified") != std::string::npos);
    CHECK(fused->applied);
  }
  CHECK_EQ(same_engine.stats().element_unverified, (size_t)1);
}

TEST(stl_id_cross_method_callgraph_seed_and_guard) {
  const std::vector<uint8_t> bytes = {0x48, 0x8B, 0x01, 0xC3, 0x48, 0x89,
                                      0x5C, 0x24, 0x08, 0x48, 0x83, 0xC4,
                                      0x28, 0x5B, 0xC3, 0x90};
  const std::vector<uint8_t> ones(16, 1);
  StlFuncFeatures ref = make_ref_feature(0x1000, kVectorSize, 16, bytes, ones);
  StlFuncFeatures target = make_feature(0x2000, "sub_140002000");
  target.size = 16;
  target.bytes = bytes;
  target.mask = ones;
  StlFuncFeatures thunk = make_feature(0x2100, "sub_140002100");
  thunk.thunk_like = true;
  thunk.callees.push_back({target.ea, target.name});

  StlIdOptions options;
  options.methods = {StlIdMethod::CallGraph, StlIdMethod::ByteSignature};
  StlIdEngine engine({target, thunk}, StlDbFacts(), options);
  load_refs(engine, "cg_seed", {ref});
  const std::vector<StlIdRow> rows = engine.run();
  const StlIdRow *cg_row = find_row(rows, thunk.ea, "callgraph");
  const StlIdRow *thunk_fused = find_row(rows, thunk.ea, "fused");
  CHECK(cg_row != nullptr);
  if (cg_row != nullptr) {
    CHECK_EQ(cg_row->name, std::string(kVectorSize));
    CHECK_EQ(cg_row->container, std::string("vector"));
    CHECK_EQ(cg_row->member, std::string("size"));
  }
  CHECK(thunk_fused != nullptr);
  if (thunk_fused != nullptr) {
    CHECK_EQ(thunk_fused->name, std::string(kVectorSize));
    CHECK(thunk_fused->applied);
  }

  StlFuncFeatures str_ref = make_ref_feature(0x1000, kVectorPush, 8, {}, {});
  str_ref.strings.push_back("vector too long");
  StlFuncFeatures str_target = make_feature(0x2000, "sub_140002000");
  str_target.strings.push_back("vector too long");
  StlFuncFeatures str_thunk = make_feature(0x2100, "sub_140002100");
  str_thunk.thunk_like = true;
  str_thunk.callees.push_back({str_target.ea, str_target.name});
  StlIdOptions str_options;
  str_options.methods = {StlIdMethod::CallGraph, StlIdMethod::StringAnchor};
  StlIdEngine str_engine({str_target, str_thunk}, StlDbFacts(), str_options);
  load_refs(str_engine, "cg_guard", {str_ref});
  const std::vector<StlIdRow> str_rows = str_engine.run();
  CHECK(find_row(str_rows, str_thunk.ea, "callgraph") == nullptr);
  const StlIdRow *str_fused = find_row(str_rows, str_thunk.ea, "fused");
  CHECK(str_fused != nullptr);
  if (str_fused != nullptr) CHECK(str_fused->name.empty());
}

TEST(stl_id_callgraph_cleanup_characterization) {
  StlFuncFeatures callee =
      make_feature(0x1000, "??1?$vector@H@std@@QEAA@XZ", false);
  StlFuncFeatures wrapper = make_feature(0x2000, "sub_140002000");
  wrapper.callees.push_back({callee.ea, callee.name});
  StlIdOptions options;
  options.methods = {StlIdMethod::CallGraph};
  StlIdEngine engine({callee, wrapper}, StlDbFacts(), options);
  load_refs(engine, "cg_cleanup", {});
  const std::vector<StlIdRow> rows = engine.run();
  CHECK(find_row(rows, wrapper.ea, "callgraph") == nullptr);
}

TEST(stl_id_symbol_rtti_callgraph_fact_propagation) {
  StlFuncFeatures thrower = make_feature(0x1000, "_CxxThrowException", false);
  StlFuncFeatures helper = make_feature(0x1100, "sub_140001100");
  helper.size = 64;
  helper.vtable_writes.push_back(0x3000);
  helper.callees.push_back({thrower.ea, thrower.name});
  StlFuncFeatures target = make_feature(0x2000, "sub_140002000");
  target.arg_types.push_back("std::vector<int> *");
  target.arg_count = 1;
  target.ret_width = 8;
  target.arg0_offsets.push_back(0);
  target.callees.push_back({helper.ea, helper.name});
  StlFuncFeatures ref = make_ref_feature(0x5000, kVectorSize, 8, {}, {});
  ref.arg_count = 1;
  ref.ret_width = 8;
  ref.arg0_offsets.push_back(0);
  ref.callees.push_back({helper.ea, "_Xlength_error"});

  StlDbFacts facts;
  facts.vtable_class[0x3000] = "length_error";
  StlIdOptions options;
  options.methods = {StlIdMethod::Symbol, StlIdMethod::Rtti,
                     StlIdMethod::HexraysType, StlIdMethod::CallGraph};

  std::vector<StlFuncFeatures> features = {thrower, helper, target};
  std::vector<StlRefRow> ref_rows;
  std::string parse_error;
  CHECK(parse_stl_db(serialize_stl_db({ref}), ref_rows, parse_error));
  const trex::interproc::detail::StlRunIndexes indexes =
      trex::interproc::detail::build_stl_indexes(features, ref_rows);
  trex::interproc::detail::StlMethodContext ctx{
      features, facts, ref_rows, options, indexes, nullptr, true, {}};
  trex::interproc::detail::method_symbol(ctx);
  CHECK_EQ(facts.known_class[0x1000], std::string("_CxxThrowException"));
  trex::interproc::detail::method_rtti(ctx);
  CHECK_EQ(facts.known_class[0x1100], std::string("_Xlength_error"));

  StlDbFacts engine_facts;
  engine_facts.vtable_class[0x3000] = "length_error";
  StlIdEngine engine({thrower, helper, target}, engine_facts, options);
  load_refs(engine, "fact_prop", {ref});
  const std::vector<StlIdRow> rows = engine.run();
  const StlIdRow *cg_row = find_row(rows, target.ea, "callgraph");
  CHECK(cg_row != nullptr);
  if (cg_row != nullptr) {
    CHECK_EQ(cg_row->name, std::string(kVectorSize));
    CHECK_EQ(cg_row->evidence, std::string("elimination"));
  }
  const StlIdRow *fused = find_row(rows, target.ea, "fused");
  CHECK(fused != nullptr);
  if (fused != nullptr) {
    CHECK_EQ(fused->name, std::string(kVectorSize));
    CHECK_EQ(fused->evidence, std::string("elimination"));
    CHECK(fused->applied);
  }
}

TEST(stl_id_flirt_byte_verification) {
  const std::vector<uint8_t> bytes = {0x48, 0x8B, 0x01, 0xC3, 0x48, 0x89,
                                      0x5C, 0x24, 0x08, 0x48, 0x83, 0xC4,
                                      0x28, 0x5B, 0xC3, 0x90};
  const std::vector<uint8_t> ones(16, 1);
  StlFuncFeatures ref = make_ref_feature(0x1000, kVectorSize, 16, bytes, ones);
  StlIdOptions options;
  options.methods = {StlIdMethod::Flirt};

  StlFuncFeatures target = make_feature(0x2000, kVectorSize);
  target.named_by_flirt = true;
  target.size = 16;
  target.bytes = bytes;
  target.mask = ones;
  StlIdEngine engine({target}, StlDbFacts(), options);
  load_refs(engine, "flirt_verify", {ref});
  const std::vector<StlIdRow> rows = engine.run();
  const StlIdRow *flirt_row = find_row(rows, target.ea, "flirt");
  const StlIdRow *fused = find_row(rows, target.ea, "fused");
  CHECK(flirt_row != nullptr);
  CHECK(fused != nullptr);
  if (flirt_row != nullptr) {
    CHECK_EQ(flirt_row->name, std::string(kVectorSize));
    CHECK_EQ(flirt_row->container, std::string("vector"));
    CHECK_EQ(flirt_row->member, std::string("size"));
    CHECK_EQ(flirt_row->evidence,
             std::string("flirt signature (byte-verified)"));
  }
  if (fused != nullptr) {
    CHECK_EQ(fused->name, std::string(kVectorSize));
    CHECK_EQ(fused->evidence, std::string("flirt signature (byte-verified)"));
    CHECK(fused->applied);
  }

  // A FLIRT name whose matched byte group has a different (container, member)
  // is rejected.
  StlFuncFeatures wrong_name = make_feature(0x2000, kMapSize);
  wrong_name.named_by_flirt = true;
  wrong_name.size = 16;
  wrong_name.bytes = bytes;
  wrong_name.mask = ones;
  StlIdEngine wrong_engine({wrong_name}, StlDbFacts(), options);
  load_refs(wrong_engine, "flirt_wrong_group", {ref});
  const std::vector<StlIdRow> wrong_rows = wrong_engine.run();
  CHECK(find_row(wrong_rows, wrong_name.ea, "flirt") == nullptr);

  // Two different (container, member) groups match the bytes: no unique group.
  StlFuncFeatures ref2 = make_ref_feature(0x1100, kMapSize, 16, bytes, ones);
  StlFuncFeatures ambiguous = make_feature(0x2000, kVectorSize);
  ambiguous.named_by_flirt = true;
  ambiguous.size = 16;
  ambiguous.bytes = bytes;
  ambiguous.mask = ones;
  StlIdEngine ambiguous_engine({ambiguous}, StlDbFacts(), options);
  load_refs(ambiguous_engine, "flirt_no_unique_group", {ref, ref2});
  const std::vector<StlIdRow> ambiguous_rows = ambiguous_engine.run();
  CHECK(find_row(ambiguous_rows, ambiguous.ea, "flirt") == nullptr);
}

TEST(stl_id_db_format_and_errors) {
  const std::string header =
      "ea\tname\tauto\timport\tflirt\tsize\targ_count\tret_"
      "width\tthunk\tmc\tgt_stl\t"
      "gt_container\tgt_member\tgt_element\targ0_offsets\talloc_sizes\targ_"
      "types\t"
      "local_types\tstrings\tcallees\targ0_forward\tvtable_writes\tvtable_"
      "reads\t"
      "data_refs\tpattern";
  CHECK_EQ(std::string(stl_db_header()), header);

  StlFuncFeatures f1 = make_feature(0x140001000, kVectorPush, false);
  f1.size = 4;
  f1.bytes = {0x48, 0x8B, 0x00, 0xC3};
  f1.mask = {1, 1, 0, 1};
  StlFuncFeatures f2 = make_feature(0x140002000, kVectorSize, false);

  CHECK(serialize_stl_row(f1).find("488B??C3") != std::string::npos);

  std::vector<StlRefRow> rows;
  std::string err;
  const std::string valid_text = serialize_stl_db({f1, f2});
  CHECK(parse_stl_db(valid_text, rows, err));
  CHECK_EQ(rows.size(), (size_t)2);
  if (rows.size() == 2) {
    CHECK_EQ(rows[0].ea, (uint64_t)0x140001000);
    CHECK_EQ(rows[1].ea, (uint64_t)0x140002000);
    CHECK_EQ(rows[0].bytes.size(), (size_t)4);
    CHECK_EQ((int)rows[0].bytes[2], 0);
    CHECK_EQ((int)rows[0].mask[2], 0);
    CHECK_EQ((int)rows[0].bytes[0], 0x48);
  }

  // CRLF, blank lines, repeated headers.
  const std::string crlf_text = header + "\r\n\r\n" + serialize_stl_row(f1) +
                                "\r\n" + "\n" + header + "\r\n" +
                                serialize_stl_row(f2) + "\r\n";
  CHECK(parse_stl_db(crlf_text, rows, err));
  CHECK_EQ(rows.size(), (size_t)2);
  if (rows.size() == 2) {
    CHECK_EQ(rows[0].ea, (uint64_t)0x140001000);
    CHECK_EQ(rows[1].ea, (uint64_t)0x140002000);
  }

  auto replace_field = [](const std::string &line, size_t index,
                          const std::string &value) {
    std::vector<std::string> cols;
    size_t start = 0;
    while (true) {
      const size_t tab = line.find('\t', start);
      if (tab == std::string::npos) {
        cols.push_back(line.substr(start));
        break;
      }
      cols.push_back(line.substr(start, tab - start));
      start = tab + 1;
    }
    if (index < cols.size()) cols[index] = value;
    std::string out;
    for (size_t i = 0; i < cols.size(); ++i) {
      if (i != 0) out.push_back('\t');
      out += cols[i];
    }
    return out;
  };
  auto parse_error = [&](const std::string &text) {
    std::vector<StlRefRow> parsed;
    std::string error;
    CHECK(!parse_stl_db(text, parsed, error));
    return error;
  };
  const std::string row = serialize_stl_row(f1);
  CHECK(parse_error("ea\tname\n").find("unexpected header") !=
        std::string::npos);
  CHECK(parse_error("140001000\tfoo\n").find("expected 25 columns") !=
        std::string::npos);
  CHECK(parse_error(replace_field(row, 0, "ZZ") + "\n").find("bad ea") !=
        std::string::npos);
  CHECK(parse_error(replace_field(row, 2, "maybe") + "\n")
            .find("bad boolean flag") != std::string::npos);
  CHECK(parse_error(replace_field(row, 19, "nocolon") + "\n")
            .find("bad callees item") != std::string::npos);
  CHECK(parse_error(replace_field(row, 19, "ZZ:name") + "\n")
            .find("bad callee ea") != std::string::npos);
  CHECK(parse_error(replace_field(row, 24, "GG") + "\n")
            .find("bad pattern byte") != std::string::npos);
  CHECK(parse_error(replace_field(row, 24, "4") + "\n")
            .find("odd pattern length") != std::string::npos);

  // load_reference_db error and acceptance paths.
  {
    StlIdEngine empty_engine({}, StlDbFacts(), StlIdOptions());
    std::string error;
    CHECK(!empty_engine.load_reference_db("", error));
    CHECK_EQ(error, std::string("empty reference database path"));
  }
  {
    const std::string missing = "trex_stl_id_test_missing_ref.tsv";
    std::remove(missing.c_str());
    StlIdEngine empty_engine({}, StlDbFacts(), StlIdOptions());
    std::string error;
    CHECK(!empty_engine.load_reference_db(missing, error));
    CHECK(error.find("could not open reference database") != std::string::npos);
  }
  {
    const std::string bad_path = "trex_stl_id_test_malformed_ref.tsv";
    CHECK(write_text(bad_path, "ea\tname\n"));
    StlIdEngine bad_engine({}, StlDbFacts(), StlIdOptions());
    std::string error;
    CHECK(!bad_engine.load_reference_db(bad_path, error));
    CHECK(error.find("reference database ") != std::string::npos);
    CHECK(error.find("unexpected header") != std::string::npos);
    std::remove(bad_path.c_str());
  }
  {
    const std::string good_path = "trex_stl_id_test_header_only.tsv";
    CHECK(write_text(good_path, header + "\n"));
    StlIdOptions options;
    options.methods = {StlIdMethod::ByteSignature};
    StlFuncFeatures target = make_feature(0x2000, "sub_140002000");
    StlIdEngine engine({target}, StlDbFacts(), options);
    std::string error;
    CHECK(engine.load_reference_db(good_path, error));
    const std::vector<StlIdRow> engine_rows = engine.run();
    CHECK_EQ(engine_rows.size(), (size_t)1);
    CHECK(engine.stats().unavailable.find(StlIdMethod::ByteSignature) ==
          engine.stats().unavailable.end());
    CHECK_EQ(engine.stats().reference_rows, (size_t)0);
    std::remove(good_path.c_str());
  }
}

TEST(stl_id_method_names_and_defaults) {
  const char *expected_names[] = {"flirt",      "bytesig", "string",
                                  "hexrays",    "layout",  "callgraph",
                                  "similarity", "symbol",  "rtti"};
  for (uint8_t i = 0; i < (uint8_t)StlIdMethod::Count; ++i) {
    const StlIdMethod m = (StlIdMethod)i;
    CHECK_EQ(std::string(stl_id_method_name(m)),
             std::string(expected_names[i]));
    StlIdMethod parsed = StlIdMethod::Count;
    CHECK(stl_id_method_from_name(stl_id_method_name(m), parsed));
    CHECK(parsed == m);
  }
  StlIdMethod rejected = StlIdMethod::Count;
  CHECK(!stl_id_method_from_name("fused", rejected));

  const std::vector<StlIdMethod> expected_defaults = {
      StlIdMethod::Flirt,        StlIdMethod::ByteSignature,
      StlIdMethod::StringAnchor, StlIdMethod::Symbol,
      StlIdMethod::CallGraph,    StlIdMethod::Similarity,
  };
  CHECK(default_stl_id_methods() == expected_defaults);
}

namespace {
StlIdRow make_plan_row(uint64_t ea, const std::string &func,
                       const std::string &method, const std::string &name,
                       double confidence = 0.8, bool applied = false) {
  StlIdRow row;
  row.ea = ea;
  row.func = func;
  row.method = method;
  row.confidence = confidence;
  row.container = "vector";
  row.member = method;
  row.name = name;
  row.applied = applied;
  return row;
}
}  // namespace

TEST(stl_id_rename_plan_fused_wins) {
  const uint64_t ea = 0x140001000;
  StlIdRow flirt = make_plan_row(ea, "sub_1", "flirt", kVectorSize, 0.9, false);
  StlIdRow bytesig =
      make_plan_row(ea, "sub_1", "bytesig", kVectorAt, 0.6, false);
  StlIdRow fused = make_plan_row(ea, "sub_1", "fused", kVectorSize, 0.95, true);
  const std::vector<StlRenameDecision> decisions =
      plan_stl_renames({flirt, bytesig, fused}, true);
  CHECK_EQ(decisions.size(), (size_t)1);
  if (decisions.size() == 1) {
    CHECK_EQ(decisions[0].ea, ea);
    CHECK_EQ(decisions[0].name, std::string(kVectorSize));
    CHECK_EQ(decisions[0].source_method, std::string("fused"));
    CHECK(decisions[0].applied);
    CHECK(!decisions[0].conflict);
  }

  fused.applied = false;
  const std::vector<StlRenameDecision> not_applied =
      plan_stl_renames({fused}, true);
  CHECK_EQ(not_applied.size(), (size_t)1);
  if (not_applied.size() == 1) CHECK(!not_applied[0].applied);
}

TEST(stl_id_rename_plan_method_fallback) {
  const uint64_t ea = 0x140002000;
  StlIdRow fused = make_plan_row(ea, "sub_2", "fused", "", 0.2, false);
  StlIdRow flirt = make_plan_row(ea, "sub_2", "flirt", kVectorSize, 0.9, false);
  const std::vector<StlRenameDecision> decisions =
      plan_stl_renames({fused, flirt}, true);
  CHECK_EQ(decisions.size(), (size_t)1);
  if (decisions.size() == 1) {
    CHECK_EQ(decisions[0].name, std::string(kVectorSize));
    CHECK_EQ(decisions[0].source_method, std::string("flirt"));
    CHECK(decisions[0].applied);
    CHECK(!decisions[0].conflict);
    CHECK_EQ(decisions[0].container, std::string("vector"));
    CHECK_EQ(decisions[0].member, std::string("flirt"));
    CHECK(decisions[0].confidence == 0.9);
  }
}

TEST(stl_id_rename_plan_conflict) {
  const uint64_t ea = 0x140003000;
  StlIdRow fused = make_plan_row(ea, "sub_3", "fused", "", 0.1, false);
  StlIdRow flirt = make_plan_row(ea, "sub_3", "flirt", kVectorSize, 0.9, false);
  StlIdRow bytesig =
      make_plan_row(ea, "sub_3", "bytesig", kVectorAt, 0.8, false);
  const std::vector<StlRenameDecision> decisions =
      plan_stl_renames({fused, flirt, bytesig}, true);
  CHECK_EQ(decisions.size(), (size_t)1);
  if (decisions.size() == 1) {
    CHECK(decisions[0].conflict);
    CHECK(decisions[0].name.empty());
    CHECK_EQ(decisions[0].source_method, std::string(""));
    CHECK(!decisions[0].applied);
    CHECK_EQ(decisions[0].func, std::string("sub_3"));
  }

  const std::vector<StlRenameDecision> no_fused =
      plan_stl_renames({flirt, bytesig}, true);
  CHECK_EQ(no_fused.size(), (size_t)1);
  if (no_fused.size() == 1) {
    CHECK(no_fused[0].conflict);
    CHECK_EQ(no_fused[0].func, std::string("sub_3"));
  }
}

TEST(stl_id_rename_plan_fused_only) {
  const uint64_t ea_fused = 0x140004000;
  const uint64_t ea_fused_empty = 0x140004100;
  const uint64_t ea_method = 0x140004200;
  StlIdRow fused =
      make_plan_row(ea_fused, "sub_4", "fused", kVectorSize, 0.95, true);
  StlIdRow fused_empty =
      make_plan_row(ea_fused_empty, "sub_4b", "fused", "", 0.1, false);
  StlIdRow method_on_fused_empty =
      make_plan_row(ea_fused_empty, "sub_4b", "bytesig", kVectorAt, 0.8, false);
  StlIdRow method_only =
      make_plan_row(ea_method, "sub_4c", "flirt", kMapSize, 0.9, false);

  const std::vector<StlRenameDecision> fused_only = plan_stl_renames(
      {fused, fused_empty, method_on_fused_empty, method_only}, false);
  CHECK_EQ(fused_only.size(), (size_t)1);
  if (fused_only.size() == 1) {
    CHECK_EQ(fused_only[0].ea, ea_fused);
    CHECK_EQ(fused_only[0].source_method, std::string("fused"));
  }

  const std::vector<StlRenameDecision> with_methods = plan_stl_renames(
      {fused, fused_empty, method_on_fused_empty, method_only}, true);
  CHECK_EQ(with_methods.size(), (size_t)3);
  if (with_methods.size() == 3) {
    CHECK_EQ(with_methods[0].ea, ea_fused);
    CHECK_EQ(with_methods[1].ea, ea_fused_empty);
    CHECK_EQ(with_methods[1].name, std::string(kVectorAt));
    CHECK_EQ(with_methods[1].source_method, std::string("bytesig"));
    CHECK_EQ(with_methods[2].ea, ea_method);
    CHECK_EQ(with_methods[2].name, std::string(kMapSize));
  }
}

TEST(stl_id_rename_plan_priority) {
  const uint64_t ea = 0x140005000;
  // bytesig appears before flirt in report order; flirt must still supply
  // provenance.
  StlIdRow bytesig =
      make_plan_row(ea, "sub_5", "bytesig", kVectorSize, 0.60, false);
  bytesig.container = "bytesig_container";
  bytesig.member = "bytesig_member";
  StlIdRow flirt =
      make_plan_row(ea, "sub_5", "flirt", kVectorSize, 0.95, false);
  flirt.container = "flirt_container";
  flirt.member = "flirt_member";
  const std::vector<StlRenameDecision> d1 =
      plan_stl_renames({bytesig, flirt}, true);
  CHECK_EQ(d1.size(), (size_t)1);
  if (d1.size() == 1) {
    CHECK_EQ(d1[0].source_method, std::string("flirt"));
    CHECK_EQ(d1[0].container, std::string("flirt_container"));
    CHECK_EQ(d1[0].member, std::string("flirt_member"));
    CHECK(d1[0].confidence == 0.95);
  }

  // Similarity appears before bytesig; bytesig outranks it.
  StlIdRow similarity =
      make_plan_row(ea, "sub_5", "similarity", kVectorSize, 0.30, false);
  const std::vector<StlRenameDecision> d2 =
      plan_stl_renames({similarity, bytesig}, true);
  CHECK_EQ(d2.size(), (size_t)1);
  if (d2.size() == 1) CHECK_EQ(d2[0].source_method, std::string("bytesig"));

  const std::vector<StlRenameDecision> d3 =
      plan_stl_renames({similarity, flirt, bytesig}, true);
  CHECK_EQ(d3.size(), (size_t)1);
  if (d3.size() == 1) CHECK_EQ(d3[0].source_method, std::string("flirt"));
}

TEST(stl_id_rename_plan_one_decision_per_ea) {
  const uint64_t ea = 0x140006000;
  std::vector<StlIdRow> rows = {
      make_plan_row(ea, "sub_6", "callgraph", kVectorSize, 0.7, false),
      make_plan_row(ea, "sub_6", "flirt", kVectorSize, 0.9, false),
      make_plan_row(ea, "sub_6", "bytesig", kVectorSize, 0.8, false),
      make_plan_row(ea, "sub_6", "fused", kVectorSize, 0.95, true),
      make_plan_row(ea, "sub_6", "fused", kMapSize, 0.10, false),
  };
  const std::vector<StlRenameDecision> decisions = plan_stl_renames(rows, true);
  CHECK_EQ(decisions.size(), (size_t)1);
  int count_at_ea = 0;
  for (const StlRenameDecision &decision : decisions) {
    if (decision.ea == ea) ++count_at_ea;
  }
  CHECK_EQ(count_at_ea, 1);
  if (decisions.size() == 1) {
    CHECK_EQ(decisions[0].name, std::string(kVectorSize));
    CHECK_EQ(decisions[0].source_method, std::string("fused"));
  }
}
