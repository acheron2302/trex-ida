#pragma once

// Symbol-free recognition of MSVC x64 C++ standard-library functions.
//
// Nine independent methods consume one shared feature vector (collected on the IDA side and
// serialised into a reference DB) and return candidates; a fusion engine resolves conflicts by
// priority. The core is IDA-free so the parser, the DB format, every method and the fusion rules
// are unit-testable without a database.
//
// Nothing here changes `stl_prior.cpp`: that file's recogniser stays the consumer of the names
// this pass recovers (`recognise_stl_callee` reads the mangled name of a call target).

#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace trex::interproc {

/// Identification methods, in the fixed fusion priority order (Flirt highest).
enum class StlIdMethod : uint8_t
{
  Flirt,
  ByteSignature,
  StringAnchor,
  HexraysType,
  LayoutShape,
  CallGraph,
  Similarity,
  Symbol,
  Rtti,
  Count,
};

/// Canonical method name ("flirt", "bytesig", "string", "hexrays", "layout", "callgraph",
/// "similarity", "symbol", "rtti").
const char *stl_id_method_name(StlIdMethod method);
bool stl_id_method_from_name(const std::string &name, StlIdMethod &method);

/// What a function name says about a standard-library function.
struct StlNameInfo
{
  bool is_stl = false;         ///< enclosing scope is std, or operator new/delete
  std::string container;       ///< "vector", "basic_string", "map", "_Tree", "" when unknown
  std::string member;          ///< "push_back", "ctor", "dtor", "_Xlength", "operator new", ""
  std::string element;         ///< first template argument as written (mangled code), "" unknown
  bool element_is_pointer = false;
};

/// Parse a mangled (or demangled) name. Never throws; unrecognised names yield is_stl = false.
StlNameInfo parse_stl_name(const std::string &name);

/// Container name from a demangled type spelling ("std::vector<int> *" -> "vector").
std::string stl_container_from_type(const std::string &type);

/// Direct call / tail-jump target that is a function entry.
struct StlCallee
{
  uint64_t ea = 0;
  std::string name;
};

/// One function's shared feature vector.
struct StlFuncFeatures
{
  uint64_t ea = 0;
  std::string name;
  bool auto_name = true;
  bool is_libfunc = false;                     ///< name came from an IDA library signature
  bool is_import = false;
  bool named_by_flirt = false;                 ///< set by the IDA side after applying a .sig
  uint32_t size = 0;
  std::vector<uint8_t> bytes;                  ///< empty when size > max_signature_bytes
  std::vector<uint8_t> mask;                   ///< 1 = defined/must-match, 0 = wildcard, same length as bytes
  std::vector<StlCallee> callees;              ///< direct call + tail-jump targets that are entries
  std::vector<std::string> strings;            ///< distinct string-literal contents referenced
  std::vector<uint64_t> data_refs;             ///< non-string data references
  uint32_t arg_count = 0;
  uint32_t ret_width = 0;
  std::vector<int64_t> arg0_offsets;           ///< sorted distinct constant displacements
  std::vector<uint64_t> arg0_forward;          ///< callees receiving this function's arg0 as arg0
  std::vector<uint32_t> alloc_sizes;           ///< constant sizes passed to allocator callees
  std::vector<std::string> arg_types;          ///< Hex-Rays types of the arguments
  std::vector<std::string> local_types;        ///< Hex-Rays types of the locals
  std::vector<uint64_t> vtable_writes;
  std::vector<uint64_t> vtable_reads;
  /// Callees that receive, as argument 0, an lvar whose Hex-Rays type names a container.
  std::vector<std::pair<uint64_t, std::string>> typed_arg0_callees;
  bool thunk_like = false;
  bool has_microcode = false;
};

/// Database-wide facts learned before / during a run.
struct StlDbFacts
{
  /// COL EA and every EA referencing it -> RTTI class name.
  std::map<uint64_t, std::string> vtable_class;
  /// EA -> class token of a known helper without a usable name (`_Xlength_error`,
  /// `_Xout_of_range`, `_Xbad_alloc`, `operator new`, `operator delete`).
  std::map<uint64_t, std::string> known_class;
};

/// One parsed row of the reference / ground-truth TSV.
struct StlRefRow
{
  uint64_t ea = 0;
  std::string name;
  bool auto_name = true;
  bool is_import = false;
  bool named_by_flirt = false;
  uint32_t size = 0;
  uint32_t arg_count = 0;
  uint32_t ret_width = 0;
  bool thunk_like = false;
  bool has_microcode = false;
  bool gt_stl = false;
  std::string gt_container;
  std::string gt_member;
  std::string gt_element;
  std::vector<int64_t> arg0_offsets;
  std::vector<uint32_t> alloc_sizes;
  std::vector<std::string> arg_types;
  std::vector<std::string> local_types;
  std::vector<std::string> strings;
  std::vector<StlCallee> callees;
  std::vector<uint64_t> arg0_forward;
  std::vector<uint64_t> vtable_writes;
  std::vector<uint64_t> vtable_reads;
  std::vector<uint64_t> data_refs;
  std::vector<uint8_t> bytes;
  std::vector<uint8_t> mask;                   ///< 1 = defined pattern byte
};

/// What one method claims about one function.
struct StlIdCandidate
{
  std::vector<std::string> containers;         ///< >1 = unresolved
  std::vector<std::string> members;            ///< empty = container-level only
  std::string element;
  std::string name;                            ///< a real mangled name from a reference row / FLIRT
  double confidence = 0.0;
  std::string evidence;
};

/// One report row.
struct StlIdRow
{
  uint64_t ea = 0;
  std::string func;
  std::string method;
  double confidence = 0.0;
  std::string container;
  std::string member;
  std::string element;
  std::string name;
  std::string evidence;
  bool applied = false;
};

/// One rename decision derived from a report.
struct StlRenameDecision
{
  uint64_t ea = 0;
  std::string func;           ///< function name at collection time
  std::string name;           ///< mangled name to write; empty when conflict
  std::string source_method;  ///< "fused" or a canonical method name
  std::string container;
  std::string member;
  double confidence = 0.0;
  bool applied = false;       ///< fused row's applied flag; true for method-sourced decisions
  bool conflict = false;      ///< per-method rows disagree and no fused name exists
};

/// Decide which report rows rename which function. A fused row carrying a name always wins;
/// with `include_method_rows`, functions the fused row left unnamed fall back to the per-method
/// rows: one distinct name renames (highest fusion priority supplies the provenance), while
/// disagreeing methods yield a conflict decision and no rename. At most one decision per EA.
std::vector<StlRenameDecision> plan_stl_renames(const std::vector<StlIdRow> &rows,
                                                bool include_method_rows);

struct StlIdOptions
{
  std::vector<StlIdMethod> methods;            ///< empty = default_stl_id_methods()
  std::string reference_db_path;
  bool flirt_unavailable = false;              ///< IDA-side signature could not be applied
  uint32_t max_mismatch = 0;                   ///< bytesig tolerance
  double similarity_max_distance = 0.15; double similarity_margin = 0.10;
};

struct StlIdStats
{
  size_t functions = 0;
  std::map<StlIdMethod, size_t> named;
  std::map<StlIdMethod, size_t> container_level;
  std::map<StlIdMethod, size_t> unavailable;
  std::map<StlIdMethod, double> seconds;
  size_t conflicts = 0;
  size_t element_unverified = 0;
  size_t reference_rows = 0;
  std::vector<std::string> log;
};

/// The methods enabled when `StlIdOptions::methods` is empty (empty = report only).
const std::vector<StlIdMethod> &default_stl_id_methods();

// ------------------------------------------------------------ DB serialisation
/// The single header line of the reference / ground-truth TSV (without trailing newline).
const char *stl_db_header();

/// Serialise one feature row (no trailing newline).
std::string serialize_stl_row(const StlFuncFeatures &features);

/// Header + one row per feature, newline-terminated.
std::string serialize_stl_db(const std::vector<StlFuncFeatures> &features);

/// Parse a reference/ground-truth TSV. Returns false and fills `error` on a malformed file.
bool parse_stl_db(const std::string &text, std::vector<StlRefRow> &rows, std::string &error);

// ------------------------------------------------------------ string anchor table
struct StlStringAnchor
{
  const char *literal;
  std::vector<std::string> containers;
};
const std::vector<StlStringAnchor> &stl_string_anchors();

// ------------------------------------------------------------ engine
class StlIdEngine
{
public:
  StlIdEngine(std::vector<StlFuncFeatures> features, StlDbFacts facts, StlIdOptions options);

  /// Parse a reference/ground-truth TSV. Returns false and fills `error` on a malformed file;
  /// a missing file is an error too (methods 2/3/6/7 then stay silent).
  bool load_reference_db(const std::string &path, std::string &error);

  /// Run every enabled method and fuse the candidates. Never throws.
  std::vector<StlIdRow> run();
  const StlIdStats &stats() const;

private:
  std::vector<StlFuncFeatures> features_;
  StlDbFacts facts_;
  StlIdOptions options_;
  std::vector<StlRefRow> refs_;
  bool refs_loaded_ = false;
  std::string ref_error_;
  StlIdStats stats_;
};

} // namespace trex::interproc
