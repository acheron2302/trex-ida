// Prototype benchmark: TRex's greedy type rounding vs. an exact minimum-cover solver.
//
// What this measures
// ------------------
// TRex's type rounding (src/trex/type_rounding.cpp; upstream
// third_party/trex/trex/src/type_rounding.rs) is a *delete-most-expensive-primitive* greedy
// heuristic over the union of all allowed primitives. The optimisation problem it approximates
// is minimum set cover:
//   universe = observed capabilities of one structural type
//   sets     = the allowed C primitives (each covering a subset of capabilities)
//   goal     = the fewest primitives whose union covers the target
//
// This program
//   1. builds the real primitive set via trex::c_types::structural_types_for_all_primitive_c_types(),
//   2. builds a corpus of structural types (real ones parsed from `.trex.structural` files, plus
//      synthetic ones sampled from the primitives),
//   3. runs the *unmodified* upstream rounding (trex::round_up) as the baseline,
//   4. runs an exact solver (bit-parallel minimum cover over precomputed subset unions),
//   5. reports per-type primitive counts and wall-clock times.
//
// The exact solver is the one described in research/type-rounding-algorithms.md:
//   * capabilities are flattened into a bitset (one bit per capability key),
//   * all subsets of size k <= max_k are precomputed once, together with a
//     "which candidates cover capability f" bitmap per capability,
//   * a query ANDs the per-capability bitmaps of the target's capabilities; the first k for
//     which the AND is non-empty is the *minimum* cover size.
//
// Build (MSVC, from the repo root; reuses the already-built core libraries): see build.bat.
//
// Usage:
//   rounding_bench.exe [--structural <file.trex.structural> ...] [--synthetic N] [--max-k K]

#include <trex/c_types.hpp>
#include <trex/containers.hpp>
#include <trex/inference_config.hpp>
#include <trex/joinable_container.hpp>
#include <trex/serialize_structural.hpp>
#include <trex/structural.hpp>
#include <trex/type_rounding.hpp>

#include <algorithm>
#include <bit>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <fstream>
#include <iterator>
#include <map>
#include <optional>
#include <random>
#include <set>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

using Words = std::vector<uint64_t>;

// ---------------------------------------------------------------------------
// Capability keys. Mirrors trex::CapabilityVec::from_structural_type
// (src/trex/type_rounding.cpp): four scalar flags plus size-keyed capability maps.
// ---------------------------------------------------------------------------
enum class KeyKind : uint8_t
{
  Pointer = 0,
  Code,
  ZeroComparable,
  ObservedBoolean,
  UpperBoundSize,
  CopySize,
  IntegerOp,
  BooleanOp,
  FloatOp,
};

struct Key
{
  KeyKind kind = KeyKind::Pointer;
  uint32_t op = 0;
  size_t size = 0;

  bool operator<(const Key &o) const
  {
    if (kind != o.kind) return kind < o.kind;
    if (op != o.op) return op < o.op;
    return size < o.size;
  }
  bool operator==(const Key &o) const
  {
    return kind == o.kind && op == o.op && size == o.size;
  }
};

class Universe
{
public:
  size_t intern(const Key &k)
  {
    auto it = index_.find(k);
    if (it != index_.end()) return it->second;
    const size_t id = keys_.size();
    index_.emplace(k, id);
    keys_.push_back(k);
    return id;
  }
  std::optional<size_t> find(const Key &k) const
  {
    auto it = index_.find(k);
    if (it == index_.end()) return std::nullopt;
    return it->second;
  }
  size_t size() const { return keys_.size(); }
  size_t words() const { return (keys_.size() + 63) / 64; }
  const std::vector<Key> &keys() const { return keys_; }

private:
  std::map<Key, size_t> index_;
  std::vector<Key> keys_;
};

// ---------------------------------------------------------------------------
// Bitset helpers.
// ---------------------------------------------------------------------------
static void set_bit(Words &w, size_t bit)
{
  w[bit / 64] |= (uint64_t{1} << (bit % 64));
}

static void clear_bit(Words &w, size_t bit)
{
  w[bit / 64] &= ~(uint64_t{1} << (bit % 64));
}

static bool test_bit(const Words &w, size_t bit)
{
  return ((w[bit / 64] >> (bit % 64)) & 1u) != 0;
}

/// `sub ⊆ sup` (set semantics).
static bool is_subset(const Words &sub, const Words &sup)
{
  for (size_t i = 0; i < sub.size(); ++i) {
    if (sub[i] & ~sup[i]) return false;
  }
  return true;
}

static bool same_bits(const Words &a, const Words &b)
{
  for (size_t i = 0; i < a.size(); ++i) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

static size_t popcount_words(const Words &w)
{
  size_t n = 0;
  for (uint64_t v : w) n += (size_t)std::popcount(v);
  return n;
}

/// Weighted size of a capability set: `sum of weights[f] over f in w`.
static uint64_t weighted_cost(const Words &w, const std::vector<uint64_t> &weights)
{
  uint64_t c = 0;
  for (size_t i = 0; i < w.size(); ++i) {
    uint64_t v = w[i];
    while (v) {
      const size_t b = (size_t)std::countr_zero(v);
      v &= v - 1;
      if (i * 64 + b < weights.size()) c += weights[i * 64 + b];
    }
  }
  return c;
}

static Words or_words(const Words &a, const Words &b)
{
  Words out(a.size());
  for (size_t i = 0; i < a.size(); ++i) out[i] = a[i] | b[i];
  return out;
}

static size_t hash_words(const Words &w)
{
  uint64_t h = 1469598103934665603ull;
  for (uint64_t v : w) {
    h ^= v;
    h *= 1099511628211ull;
  }
  return (size_t)h;
}

// ---------------------------------------------------------------------------
// Structural type -> capability keys.
// ---------------------------------------------------------------------------
static void collect_keys(const trex::StructuralType &st, Universe &u)
{
  const trex::InferenceConfig &cfg = trex::config();
  if (cfg.allow_type_rounding_based_on_upper_bound_size && st.upper_bound_size.has_value()) {
    u.intern(Key{KeyKind::UpperBoundSize, 0, *st.upper_bound_size});
  }
  for (size_t s : st.copy_sizes) u.intern(Key{KeyKind::CopySize, 0, s});
  for (const auto &[op, sz] : st.integer_ops)
    u.intern(Key{KeyKind::IntegerOp, (uint32_t)op, sz});
  for (const auto &[op, sz] : st.boolean_ops)
    u.intern(Key{KeyKind::BooleanOp, (uint32_t)op, sz});
  for (const auto &[op, sz] : st.float_ops)
    u.intern(Key{KeyKind::FloatOp, (uint32_t)op, sz});
  if (st.pointer_to.has_value()) u.intern(Key{KeyKind::Pointer});
  if (st.observed_code) u.intern(Key{KeyKind::Code});
  if (st.zero_comparable) u.intern(Key{KeyKind::ZeroComparable});
  if (st.observed_boolean) u.intern(Key{KeyKind::ObservedBoolean});
}

static Words mask_of(const trex::StructuralType &st, const Universe &u)
{
  const trex::InferenceConfig &cfg = trex::config();
  Words w(u.words(), 0);
  auto put = [&](KeyKind kind, uint32_t op, size_t size) {
    if (auto id = u.find(Key{kind, op, size})) set_bit(w, *id);
  };
  if (cfg.allow_type_rounding_based_on_upper_bound_size && st.upper_bound_size.has_value())
    put(KeyKind::UpperBoundSize, 0, *st.upper_bound_size);
  for (size_t s : st.copy_sizes) put(KeyKind::CopySize, 0, s);
  for (const auto &[op, sz] : st.integer_ops) put(KeyKind::IntegerOp, (uint32_t)op, sz);
  for (const auto &[op, sz] : st.boolean_ops) put(KeyKind::BooleanOp, (uint32_t)op, sz);
  for (const auto &[op, sz] : st.float_ops) put(KeyKind::FloatOp, (uint32_t)op, sz);
  if (st.pointer_to.has_value()) put(KeyKind::Pointer, 0, 0);
  if (st.observed_code) put(KeyKind::Code, 0, 0);
  if (st.zero_comparable) put(KeyKind::ZeroComparable, 0, 0);
  if (st.observed_boolean) put(KeyKind::ObservedBoolean, 0, 0);
  return w;
}

// ---------------------------------------------------------------------------
// Exact minimum-cover solver.
//
// For every size k <= max_k the solver precomputes all C(n, k) subsets of the (dominance
// reduced) primitive set, together with a bitmap per capability key that marks the candidates
// covering it. A query ANDs the bitmaps of the target's capabilities: the first k with a
// non-empty AND is the optimal cover size.
// ---------------------------------------------------------------------------
class ExactRounder
{
public:
  struct Result
  {
    std::vector<size_t> primitives; // indices into the reduced primitive list
    size_t size = 0;
    bool found = false;
    bool truncated = false; // true when no cover of size <= max_k exists
    size_t union_popcount = 0;
    uint64_t weighted_cost = 0; // number of capabilities in the cover's union
    uint64_t cost = 0;         // weighted size of the cover's union
    size_t level = 0;          // cover size the answer was taken from
  };

  /// `weights` gives a per-capability weight (one entry per capability key); the default is
  /// 1 for every key, which makes the weighted cost equal to the plain union size.
  /// `reduce` enables the dominance reduction; it preserves minimum-*cardinality* covers but
  /// not minimum-over-coverage ones (a dominated primitive can be the tighter one), so the
  /// precision objective must be solved on the full primitive set.
  ExactRounder(std::vector<std::string> names, std::vector<Words> masks, size_t max_k,
               std::vector<uint64_t> weights = {}, bool reduce = true)
      : names_(std::move(names)), masks_(std::move(masks)), max_k_(max_k), reduce_(reduce)
  {
    reduce_dominated();
    weights_.assign(masks_.empty() ? 0 : masks_[0].size() * 64, 1);
    if (!weights.empty()) {
      for (size_t i = 0; i < weights.size() && i < weights_.size(); ++i) weights_[i] = weights[i];
    }
    build_tables();
  }

  size_t reduced_primitive_count() const { return masks_.size(); }
  size_t original_primitive_count() const { return original_count_; }
  size_t dropped_primitive_count() const { return original_count_ - masks_.size(); }
  size_t table_words() const { return table_words_; }
  const std::string &name_of(size_t reduced_idx) const { return names_[reduced_idx]; }
  const std::vector<Words> &reduced_masks() const { return masks_; }
  /// Maps a reduced primitive index back to the index in the original primitive list.
  const std::vector<size_t> &original_indices() const { return original_indices_; }

  Result solve(const Words &target) const
  {
    Result res;
    if (popcount_words(target) == 0) {
      res.found = true; // an empty target needs no primitive at all
      res.size = 0;
      return res;
    }
    for (size_t k = 1; k <= max_k_; ++k) {
      const Level &lvl = levels_[k];
      if (lvl.candidates.empty()) continue;
      const size_t nwords = lvl.nwords;
      Words acc(nwords, ~uint64_t{0});
      // The intersection is empty only when *every* word is zero; a single zero word just
      // means "no candidate in this 64-candidate block covers this capability".
      size_t nonzero_words = nwords;
      bool empty = false;
      for (size_t bit = 0; bit < key_count_ && !empty; ++bit) {
        if (!test_bit(target, bit)) continue;
        const Words &cov = lvl.cover[bit];
        for (size_t w = 0; w < nwords; ++w) {
          if (acc[w] == 0) continue;
          acc[w] &= cov[w];
          if (acc[w] == 0) {
            if (--nonzero_words == 0) { empty = true; break; }
          }
        }
      }
      if (empty) continue;
      for (size_t w = 0; w < nwords; ++w) {
        if (acc[w] == 0) continue;
        const size_t cand = w * 64 + (size_t)std::countr_zero(acc[w]);
        res.primitives = lvl.candidates[cand].prims;
        res.size = res.primitives.size();
        res.found = true;
        return res;
      }
    }
    res.truncated = true;
    return res;
  }

  /// Solve with the **precision objective**: minimise the capabilities the cover provides
  /// beyond the target (over-coverage), tie-broken by the number of primitives.
  ///
  ///   over-coverage(T, S) = |U(S) \ T| = |U(S)| - |T|      (U(S) = union of the cover)
  ///
  /// so minimising over-coverage is minimising the size of the cover's union — a property of
  /// the *candidate* alone, independent of the target. (With per-capability weights `w` the
  /// same identity holds: `sum_{f in U(S)\T} w(f) = W(U(S)) - W(T)`.) The union size is
  /// therefore precomputed once, and the per-level tables are reused unchanged: only the
  /// order of the candidates inside a level depends on the objective.
  ///
  /// The candidates of a level are sorted by that cost, so the *first* covering candidate of
  /// a level is that level's optimum. Levels are scanned in increasing size, and a level's
  /// minimum cost is non-decreasing in the level size (dropping a primitive from a (k+1)-subset
  /// yields a k-subset whose union is no larger), so the scan can stop as soon as a level's
  /// minimum cost is not better than the incumbent.
  Result solve_precise(const Words &target, bool use_prune = true) const
  {
    Result res;
    if (popcount_words(target) == 0) {
      res.found = true; // an empty target needs no primitive at all
      res.size = 0;
      return res;
    }
    bool have = false;
    uint64_t best_cost = 0;
    const Candidate *best = nullptr;
    size_t best_level = 0;
    for (size_t k = 1; k <= max_k_; ++k) {
      const Level &lvl = levels_[k];
      if (lvl.candidates.empty()) continue;
      if (use_prune && have && lvl.candidates[0].cost >= best_cost) break;
      const size_t nwords = lvl.nwords;
      Words acc(nwords, ~uint64_t{0});
      size_t nonzero_words = nwords;
      bool empty = false;
      for (size_t bit = 0; bit < key_count_ && !empty; ++bit) {
        if (!test_bit(target, bit)) continue;
        const Words &cov = lvl.cover[bit];
        for (size_t w = 0; w < nwords; ++w) {
          if (acc[w] == 0) continue;
          acc[w] &= cov[w];
          if (acc[w] == 0) {
            if (--nonzero_words == 0) { empty = true; break; }
          }
        }
      }
      if (empty) continue;
      for (size_t w = 0; w < nwords; ++w) {
        if (acc[w] == 0) continue;
        const size_t cand = w * 64 + (size_t)std::countr_zero(acc[w]);
        const Candidate &c = lvl.candidates[cand];
        // Strictly better only: the levels are scanned in increasing size, so an equal cost
        // keeps the smaller cover.
        if (!have || c.cost < best_cost) {
          have = true;
          best_cost = c.cost;
          best = &c;
          best_level = k;
        }
        break;
      }
    }
    if (!have) {
      res.truncated = true;
      return res;
    }
    res.primitives = best->prims;
    res.size = best->prims.size();
    res.union_popcount = best->popcount;
    res.cost = best_cost;
    res.level = best_level;
    res.found = true;
    return res;
  }

  std::vector<size_t> candidate_counts() const
  {
    std::vector<size_t> out;
    for (size_t k = 1; k <= max_k_; ++k) out.push_back(levels_[k].candidates.size());
    return out;
  }

  /// Per level: the number of candidates, the bitmap words per capability, and the minimum
  /// union cost of that level (the bound the precision scan prunes with).
  struct LevelInfo
  {
    size_t candidates = 0;
    size_t words = 0;
    uint64_t min_cost = 0;
    uint64_t max_cost = 0;
  };
  std::vector<LevelInfo> level_info() const
  {
    std::vector<LevelInfo> out;
    for (size_t k = 1; k <= max_k_; ++k) {
      const Level &lvl = levels_[k];
      LevelInfo info;
      info.candidates = lvl.candidates.size();
      info.words = lvl.nwords;
      if (!lvl.candidates.empty()) {
        info.min_cost = lvl.candidates.front().cost;
        info.max_cost = lvl.candidates.back().cost;
      }
      out.push_back(info);
    }
    return out;
  }

  /// Reference implementation of the precision objective: scan *every* precomputed candidate
  /// and keep the one with the smallest union cost (ties: fewer primitives). Used to verify
  /// the bit-parallel query.
  Result solve_precise_brute(const Words &target) const
  {
    Result res;
    if (popcount_words(target) == 0) {
      res.found = true;
      res.size = 0;
      return res;
    }
    bool have = false;
    for (size_t k = 1; k <= max_k_; ++k) {
      const Level &lvl = levels_[k];
      for (const Candidate &c : lvl.candidates) {
        if (!is_subset(target, c.uni)) continue;
        if (!have || c.cost < res.cost) {
          res.cost = c.cost;
          res.primitives = c.prims;
          res.size = c.prims.size();
          res.union_popcount = c.popcount;
          res.level = k;
          have = true;
        }
      }
    }
    res.found = have;
    if (!have) res.truncated = true;
    return res;
  }

  /// Debug helper: per level, how many precomputed candidates actually cover `target`
  /// (checked against the stored union masks, not the cover bitmaps).
  std::vector<size_t> brute_covers_per_level(const Words &target) const
  {
    std::vector<size_t> out;
    for (size_t k = 1; k <= max_k_; ++k) {
      size_t n = 0;
      for (const Candidate &c : levels_[k].candidates) {
        if (is_subset(target, c.uni)) n++;
      }
      out.push_back(n);
    }
    return out;
  }

  /// Debug helper: check that the cover bitmaps agree with the candidate union masks.
  std::string verify_tables(const Words &target) const
  {
    std::ostringstream os;
    for (size_t k = 1; k <= max_k_; ++k) {
      const Level &lvl = levels_[k];
      // 1) every candidate that covers the target must be marked in every target bit's bitmap
      for (size_t c = 0; c < lvl.candidates.size(); ++c) {
        if (!is_subset(target, lvl.candidates[c].uni)) continue;
        for (size_t bit = 0; bit < key_count_; ++bit) {
          if (!test_bit(target, bit)) continue;
          if (!test_bit(lvl.cover[bit], c)) {
            os << "level " << k << ": candidate " << c << " covers the target but bit " << bit
               << " does not mark it\n";
            return os.str();
          }
        }
      }
      // 2) the AND over the target bits must be non-empty when a covering candidate exists
      size_t brute = 0;
      for (const Candidate &c : lvl.candidates) {
        if (is_subset(target, c.uni)) brute++;
      }
      if (brute == 0) continue;
      Words acc(lvl.nwords, ~uint64_t{0});
      for (size_t bit = 0; bit < key_count_; ++bit) {
        if (!test_bit(target, bit)) continue;
        for (size_t w = 0; w < lvl.nwords; ++w) acc[w] &= lvl.cover[bit][w];
      }
      size_t and_count = 0;
      for (size_t w = 0; w < lvl.nwords; ++w) and_count += (size_t)std::popcount(acc[w]);
      if (and_count == 0) {
        os << "level " << k << ": " << brute << " covering candidates but AND is empty\n";
        return os.str();
      }
    }
    return "ok";
  }

private:
  struct Candidate
  {
    std::vector<size_t> prims;
    Words uni;
    size_t popcount = 0;
    uint64_t cost = 0; // weighted size of `uni`
  };

  struct Level
  {
    std::vector<Candidate> candidates;
    std::vector<Words> cover; // per capability key: bitmap of candidates covering it
    size_t nwords = 0;
  };

  /// Drop a primitive B when some other primitive A covers a superset of B's capabilities:
  /// A can always replace B in any cover at the same cost.
  void reduce_dominated()
  {
    original_count_ = masks_.size();
    if (!reduce_) {
      // Keep every primitive; the reduced index is the original index.
      original_indices_.resize(masks_.size());
      for (size_t i = 0; i < masks_.size(); ++i) original_indices_[i] = i;
      return;
    }
    std::vector<bool> dropped(masks_.size(), false);
    for (size_t i = 0; i < masks_.size(); ++i) {
      for (size_t j = 0; j < masks_.size(); ++j) {
        if (i == j || dropped[j]) continue;
        if (is_subset(masks_[i], masks_[j])) {
          // j covers everything i covers (and possibly more): i is redundant.
          if (!same_bits(masks_[i], masks_[j]) || j < i) {
            dropped[i] = true;
            break;
          }
        }
      }
    }
    std::vector<std::string> names;
    std::vector<Words> masks;
    for (size_t i = 0; i < masks_.size(); ++i) {
      if (dropped[i]) continue;
      names.push_back(names_[i]);
      masks.push_back(masks_[i]);
      original_indices_.push_back(i);
    }
    names_ = std::move(names);
    masks_ = std::move(masks);
  }

  void build_tables()
  {
    key_count_ = masks_.empty() ? 0 : masks_[0].size() * 64;
    levels_.resize(max_k_ + 1);
    const size_t n = masks_.size();

    for (size_t k = 1; k <= max_k_ && k <= n; ++k) {
      Level &lvl = levels_[k];
      std::vector<size_t> combo(k);
      std::function<void(size_t, size_t)> rec = [&](size_t start, size_t depth) {
        if (depth == k) {
          Candidate cand;
          cand.prims = combo;
          cand.uni.assign(masks_[0].size(), 0);
          for (size_t p : combo) cand.uni = or_words(cand.uni, masks_[p]);
          cand.popcount = popcount_words(cand.uni);
          cand.cost = weighted_cost(cand.uni, weights_);
          lvl.candidates.push_back(std::move(cand));
          return;
        }
        for (size_t i = start; i + (k - depth) <= n; ++i) {
          combo[depth] = i;
          rec(i + 1, depth + 1);
        }
      };
      rec(0, 0);
      // Ordered by the objective: the cover's union cost first (weighted union size), then the
      // plain union size, then the primitive indices for determinism. The first *covering*
      // candidate in this order is therefore the best one of its level.
      std::sort(lvl.candidates.begin(), lvl.candidates.end(),
                [](const Candidate &a, const Candidate &b) {
                  if (a.cost != b.cost) return a.cost < b.cost;
                  if (a.popcount != b.popcount) return a.popcount < b.popcount;
                  return a.prims < b.prims;
                });
      lvl.nwords = (lvl.candidates.size() + 63) / 64;
      lvl.cover.assign(key_count_, Words(lvl.nwords, 0));
      for (size_t c = 0; c < lvl.candidates.size(); ++c) {
        for (size_t bit = 0; bit < key_count_; ++bit) {
          if (test_bit(lvl.candidates[c].uni, bit)) set_bit(lvl.cover[bit], c);
        }
      }
      table_words_ += lvl.cover.size() * lvl.nwords;
    }
  }

  std::vector<std::string> names_;
  std::vector<Words> masks_;
  std::vector<size_t> original_indices_;
  std::vector<uint64_t> weights_; // per capability key
  bool reduce_ = true;
  size_t max_k_ = 4;
  size_t original_count_ = 0;
  size_t key_count_ = 0;
  size_t table_words_ = 0;
  std::vector<Level> levels_;
};

// ---------------------------------------------------------------------------
// Minimal parser for the `.trex.structural` text format.
//
// The repo exposes `trex::parse_serializable_structural_types` in a header, but the template
// body of `detail::parse_serialize_impl` lives only in src/trex/serialize_structural.cpp and
// is never explicitly instantiated for the free function, so the header API does not link from
// an outside translation unit (verified: LNK2019 on `parse_serialize_impl<ExternalVariable>`).
// This parser therefore reads the same text format directly. It only understands the fields
// that matter for type rounding.
// ---------------------------------------------------------------------------
static const char *kIntegerOpNames[] = {
    "Add", "Sub", "Mult", "UDiv", "SDiv", "URem", "SRem", "And", "Or", "Xor", "Eq",
    "Neq", "ULt", "SLt", "UCarry", "SCarry", "SBorrow", "OnesComplement", "TwosComplement",
    "Popcount", "ZeroExtendSrc", "SignExtendSrc", "ZeroExtendTgt", "SignExtendTgt",
    "LeftShift", "URightShift", "SRightShift", "ShiftAmount", "ConvertToFloat",
    "ConvertFromFloatTrunc"};
static const char *kBooleanOpNames[] = {"Negate", "And", "Or", "Xor"};
static const char *kFloatOpNames[] = {"Add", "Sub", "Mult", "Div", "Eq", "Neq", "Lt", "LEq",
                                      "Sqrt", "Abs", "Neg", "Ceil", "Floor", "Round",
                                      "ConvertFromInt", "ConvertToIntTrunc",
                                      "ConvertFromDifferentSizedFloat",
                                      "ConvertToDifferentSizedFloat"};

static std::string trim(const std::string &s)
{
  size_t a = 0;
  while (a < s.size() && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r')) ++a;
  size_t b = s.size();
  while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r')) --b;
  return s.substr(a, b - a);
}

/// Parse the `{a_1, b_2}` list format used for size-keyed capability sets.
template <class Op>
static std::set<std::pair<Op, size_t>> parse_op_size_list(const std::string &body,
                                                           const std::vector<Op> &ops,
                                                           const std::vector<const char *> &names)
{
  std::set<std::pair<Op, size_t>> out;
  std::string inner = body;
  if (!inner.empty() && inner.front() == '{') inner.erase(inner.begin());
  if (!inner.empty() && inner.back() == '}') inner.pop_back();
  std::stringstream ss(inner);
  std::string item;
  while (std::getline(ss, item, ',')) {
    item = trim(item);
    if (item.empty()) continue;
    const size_t u = item.find('_');
    if (u == std::string::npos) continue;
    const std::string opname = item.substr(0, u);
    const size_t sz = (size_t)std::stoull(item.substr(u + 1));
    bool found = false;
    for (size_t i = 0; i < ops.size() && i < names.size(); ++i) {
      if (names[i] == opname) {
        out.insert({ops[i], sz});
        found = true;
        break;
      }
    }
    if (!found) std::fprintf(stderr, "warning: unknown op '%s'\n", opname.c_str());
  }
  return out;
}

static std::vector<trex::StructuralType> parse_structural_text(const std::string &text,
                                                               const trex::Index *dummy_pointer_index)
{
  std::vector<trex::StructuralType> out;
  std::istringstream in(text);
  std::string line;
  bool in_structural = false;
  trex::StructuralType current;
  bool have_current = false;

  const std::vector<trex::IntegerOp> &iops = trex::all_integer_ops();
  const std::vector<trex::BooleanOp> &bops = trex::all_boolean_ops();
  const std::vector<trex::FloatOp> &fops = trex::all_float_ops();

  while (std::getline(in, line)) {
    if (!in_structural) {
      if (trim(line) == "STRUCTURAL_TYPES") in_structural = true;
      continue;
    }
    if (line.empty()) continue;
    if (line.size() >= 2 && line[0] == '\t' && line[1] == '\t') {
      const std::string body = line.substr(2);
      const size_t tab = body.find('\t');
      const std::string desc = trim(tab == std::string::npos ? body : body.substr(0, tab));
      const std::string val = tab == std::string::npos ? "" : trim(body.substr(tab + 1));
      if (desc == "UPPER_BOUND_SIZE") {
        current.upper_bound_size = (size_t)std::stoull(val);
      } else if (desc == "COPY_SIZES") {
        std::set<size_t> sizes;
        std::string inner = val;
        if (!inner.empty() && inner.front() == '{') inner.erase(inner.begin());
        if (!inner.empty() && inner.back() == '}') inner.pop_back();
        std::stringstream ss(inner);
        std::string item;
        while (std::getline(ss, item, ',')) {
          item = trim(item);
          if (!item.empty()) sizes.insert((size_t)std::stoull(item));
        }
        current.copy_sizes = std::move(sizes);
      } else if (desc == "ZERO_COMPARABLE") {
        current.zero_comparable = true;
      } else if (desc == "OBSERVED_CODE") {
        current.observed_code = true;
      } else if (desc == "OBSERVED_BOOLEAN") {
        current.observed_boolean = true;
      } else if (desc == "POINTER_TO") {
        current.pointer_to = *dummy_pointer_index;
      } else if (desc == "INTEGER_OPS") {
        current.integer_ops = parse_op_size_list<trex::IntegerOp>(
            val, iops, {kIntegerOpNames, kIntegerOpNames + (sizeof(kIntegerOpNames) / sizeof(char *))});
      } else if (desc == "BOOLEAN_OPS") {
        current.boolean_ops = parse_op_size_list<trex::BooleanOp>(
            val, bops, {kBooleanOpNames, kBooleanOpNames + (sizeof(kBooleanOpNames) / sizeof(char *))});
      } else if (desc == "FLOAT_OPS") {
        current.float_ops = parse_op_size_list<trex::FloatOp>(
            val, fops, {kFloatOpNames, kFloatOpNames + (sizeof(kFloatOpNames) / sizeof(char *))});
      }
      continue;
    }
    if (line[0] == '\t') {
      if (have_current) out.push_back(current);
      current = trex::StructuralType{};
      have_current = true;
      continue;
    }
  }
  if (have_current) out.push_back(current);
  return out;
}

// ---------------------------------------------------------------------------
// Bit-parallel re-implementation of the upstream greedy ("delete the most expensive
// removable primitive"), used as a control that separates *algorithmic* differences from
// *data-structure* differences (upstream keeps capabilities in std::map<key,count>).
//
// The expensiveness order mirrors trex::CapabilityVec::compare_expensiveness_to:
//   is_pointer, is_code, [unsigned-only integer ops], zero_comparable, observed_boolean,
//   upper-bound sizes, copy sizes, integer ops, boolean ops, float ops
// each compared by the number of distinct capabilities of that class.
// ---------------------------------------------------------------------------
class BitGreedyRounder
{
public:
  struct Result
  {
    std::vector<size_t> primitives;
    size_t size = 0;
  };

  BitGreedyRounder(std::vector<std::string> names, std::vector<Words> masks,
                   const Universe &u, std::vector<Key> keys)
      : names_(std::move(names)), masks_(std::move(masks)), keys_(std::move(keys))
  {
    // Per-primitive expensiveness vector.
    for (const Words &m : masks_) {
      std::vector<uint32_t> e(11, 0);
      for (size_t bit = 0; bit < u.size(); ++bit) {
        if (!test_bit(m, bit)) continue;
        const Key &k = keys_[bit];
        switch (k.kind) {
          case KeyKind::Pointer: e[0] = 1; break;
          case KeyKind::Code: e[1] = 1; break;
          case KeyKind::ZeroComparable: e[4] = 1; break;
          case KeyKind::ObservedBoolean: e[5] = 1; break;
          case KeyKind::UpperBoundSize: e[6]++; break;
          case KeyKind::CopySize: e[7]++; break;
          case KeyKind::IntegerOp:
            e[8]++;
            if (trex::is_signed_op((trex::IntegerOp)k.op) == std::optional<bool>(false)) e[2]++;
            break;
          case KeyKind::BooleanOp: e[9]++; break;
          case KeyKind::FloatOp: e[10]++; break;
        }
      }
      expensiveness_.push_back(std::move(e));
    }
    // Cheapest first; the greedy deletes from the most expensive end.
    order_.resize(masks_.size());
    for (size_t i = 0; i < order_.size(); ++i) order_[i] = i;
    std::stable_sort(order_.begin(), order_.end(), [&](size_t i, size_t j) {
      for (size_t c = 0; c < expensiveness_[i].size(); ++c) {
        if (expensiveness_[i][c] != expensiveness_[j][c])
          return expensiveness_[i][c] < expensiveness_[j][c];
      }
      return false;
    });
  }

  Result solve(const Words &target) const
  {
    // counts[key] = how many of the selected primitives provide that capability.
    std::vector<uint32_t> counts(keys_.size(), 0);
    for (const Words &m : masks_) {
      for (size_t bit = 0; bit < keys_.size(); ++bit) {
        if (test_bit(m, bit)) counts[bit]++;
      }
    }
    Result res;
    std::vector<uint32_t> candidate_counts;
    for (auto it = order_.rbegin(); it != order_.rend(); ++it) {
      const size_t p = *it;
      // Tentatively remove p's contribution.
      candidate_counts = counts;
      for (size_t bit = 0; bit < keys_.size(); ++bit) {
        if (test_bit(masks_[p], bit) && candidate_counts[bit] > 0) candidate_counts[bit]--;
      }
      bool still_covered = true;
      for (size_t bit = 0; bit < keys_.size(); ++bit) {
        if (!test_bit(target, bit)) continue;
        if (candidate_counts[bit] == 0) { still_covered = false; break; }
      }
      if (still_covered) {
        counts = candidate_counts; // p is redundant -> drop it
      } else {
        res.primitives.push_back(p); // p is needed
      }
    }
    res.size = res.primitives.size();
    return res;
  }

  const std::string &name_of(size_t idx) const { return names_[idx]; }

private:
  std::vector<std::string> names_;
  std::vector<Words> masks_;
  std::vector<Key> keys_;
  std::vector<std::vector<uint32_t>> expensiveness_;
  std::vector<size_t> order_;
};

// ---------------------------------------------------------------------------
// Corpus.
// ---------------------------------------------------------------------------
struct Sample
{
  std::string label;
  bool synthetic = false;
  trex::StructuralType stype;
  Words target;
  bool coverable = false;     // every target capability is covered by some primitive
  bool needs_padding = false;  // uncovered copy/upper-bound sizes (repo emits padding[N])
  bool impossible = false;     // uncovered capability of another kind
};

struct GreedyOutcome
{
  size_t primitives = 0;
  size_t paddings = 0;
  std::vector<std::string> names;
};

using RoundingMap
    = trex::IndexMap<std::pair<trex::StructuralType,
                               trex::unordered::UnorderedSet<trex::RoundedIdx>>>;

static GreedyOutcome greedy_for(const RoundingMap &rounding, const trex::Index &idx)
{
  GreedyOutcome out;
  const auto *pair = rounding.get(idx);
  if (pair == nullptr) return out;
  for (const auto &ri : pair->second.iter()) {
    if (ri.kind == trex::RoundedIdx::Kind::Primitive) {
      out.primitives++;
      out.names.push_back(ri.name);
    } else {
      out.paddings++;
    }
  }
  return out;
}

struct Stats
{
  size_t compared = 0;
  size_t repo_total = 0;
  size_t bit_total = 0;
  size_t exact_total = 0;
  size_t repo_larger = 0;   // repo greedy uses more primitives than the optimum
  size_t bit_larger = 0;    // bit-parallel greedy uses more primitives than the optimum
  size_t exact_larger = 0;  // optimum uses more primitives than the repo greedy
  size_t repo_hist[8] = {0};
  size_t bit_hist[8] = {0};
  size_t exact_hist[8] = {0};
  size_t repo_over = 0;     // capabilities covered beyond the target (repo greedy)
  size_t exact_over = 0;    // capabilities covered beyond the target (optimum)

  // Precision objective (min over-coverage, tie-break: fewer primitives).
  size_t prec_total = 0;       // primitives used by the precision-optimal cover
  size_t prec_over = 0;        // capabilities covered beyond the target (precision optimum)
  size_t prec_hist[8] = {0};
  size_t prec_level_hist[20] = {0}; // cover size of the precision-optimal cover
  size_t prec_differs = 0;     // precision cover != minimum-count cover
  size_t prec_more = 0;        // precision cover uses more primitives than the minimum-count one
  size_t prec_fewer = 0;       // ... and fewer
  size_t prec_over_better = 0; // precision cover has a smaller over-coverage
  size_t prec_over_worse = 0;  // ... and a larger one (must stay 0: the greedy is feasible)
  size_t prec_worse_than_greedy = 0; // must stay 0: the greedy's cover is a feasible solution

  // Minimum-count cover over the *full* primitive set (same set the precision objective uses).
  size_t full_total = 0;
  size_t full_over = 0;
  size_t full_hist[8] = {0};
  size_t full_larger = 0; // full-set minimum count above the reduced-set minimum count

  void add_full(size_t full_count, size_t full_over_count, size_t reduced_min)
  {
    full_total += full_count;
    full_over += full_over_count;
    full_hist[std::min<size_t>(full_count, 7)]++;
    if (full_count > reduced_min) full_larger++;
  }

  void add(size_t repo, size_t bit, size_t exact, size_t repo_over_count, size_t exact_over_count)
  {
    compared++;
    repo_total += repo;
    bit_total += bit;
    exact_total += exact;
    repo_over += repo_over_count;
    exact_over += exact_over_count;
    repo_hist[std::min<size_t>(repo, 7)]++;
    bit_hist[std::min<size_t>(bit, 7)]++;
    exact_hist[std::min<size_t>(exact, 7)]++;
    if (repo > exact) repo_larger++;
    if (bit > exact) bit_larger++;
    if (exact > repo) exact_larger++;
  }
  void add_precise(size_t prec_count, size_t prec_over_count, size_t level, size_t exact_count,
                   size_t exact_over_count, size_t repo_over_count)
  {
    prec_total += prec_count;
    prec_over += prec_over_count;
    prec_hist[std::min<size_t>(prec_count, 7)]++;
    prec_level_hist[std::min<size_t>(level, 19)]++;
    if (prec_count != exact_count) prec_differs++;
    if (prec_count > exact_count) prec_more++;
    if (prec_count < exact_count) prec_fewer++;
    if (prec_over_count < exact_over_count) prec_over_better++;
    if (prec_over_count > exact_over_count) prec_over_worse++;
    if (prec_over_count > repo_over_count) prec_worse_than_greedy++;
  }
  void print(const char *label) const
  {
    std::printf("\n--- %s ---\n", label);
    std::printf("compared                  : %zu\n", compared);
    std::printf("repo-greedy histogram     :");
    for (size_t i = 0; i < 8; ++i) std::printf(" %zu", repo_hist[i]);
    std::printf("\nbit-greedy  histogram     :");
    for (size_t i = 0; i < 8; ++i) std::printf(" %zu", bit_hist[i]);
    std::printf("\nexact      histogram     :");
    for (size_t i = 0; i < 8; ++i) std::printf(" %zu", exact_hist[i]);
    std::printf("\nprecision  histogram     :");
    for (size_t i = 0; i < 8; ++i) std::printf(" %zu", prec_hist[i]);
    std::printf("\n");
    std::printf("repo-greedy total / mean  : %zu / %.3f\n", repo_total,
                compared ? (double)repo_total / (double)compared : 0.0);
    std::printf("bit-greedy  total / mean  : %zu / %.3f\n", bit_total,
                compared ? (double)bit_total / (double)compared : 0.0);
    std::printf("exact      total / mean  : %zu / %.3f\n", exact_total,
                compared ? (double)exact_total / (double)compared : 0.0);
    std::printf("exact-full total / mean : %zu / %.3f\n", full_total,
                compared ? (double)full_total / (double)compared : 0.0);
    std::printf("precision  total / mean  : %zu / %.3f\n", prec_total,
                compared ? (double)prec_total / (double)compared : 0.0);
    std::printf("repo-greedy above optimum : %zu (%.2f%%)\n", repo_larger,
                compared ? 100.0 * (double)repo_larger / (double)compared : 0.0);
    std::printf("bit-greedy  above optimum : %zu (%.2f%%)\n", bit_larger,
                compared ? 100.0 * (double)bit_larger / (double)compared : 0.0);
    std::printf("optimum above repo-greedy  : %zu\n", exact_larger);
    std::printf("mean over-coverage        : repo %.2f, exact %.2f, exact-full %.2f, precision %.2f"
                " capabilities\n",
                compared ? (double)repo_over / (double)compared : 0.0,
                compared ? (double)exact_over / (double)compared : 0.0,
                compared ? (double)full_over / (double)compared : 0.0,
                compared ? (double)prec_over / (double)compared : 0.0);
    std::printf("full-set min count above reduced-set min count: %zu (must be 0)\n", full_larger);
    std::printf("precision vs min-count    : %zu differ, %zu use more primitives, %zu fewer\n",
                prec_differs, prec_more, prec_fewer);
    std::printf("precision over-coverage   : better on %zu, worse on %zu\n", prec_over_better,
                prec_over_worse);
    std::printf("precision cover size hist :");
    for (size_t i = 0; i < 20; ++i)
      if (prec_level_hist[i]) std::printf(" k=%zu:%zu", i, prec_level_hist[i]);
    std::printf("\n");
    std::printf("INVARIANT precision over-coverage > greedy's: %zu (must be 0)\n",
                prec_worse_than_greedy);
  }
};

// ---------------------------------------------------------------------------
// Exact solver, second implementation: depth-first branch and bound over the
// *elements* (Algorithm X shape) instead of the precomputed subset tables.
//
// Objective: lexicographic (|U(S)|, |S|) — the precision objective of the note.
//   * branch on the uncovered target capability with the fewest remaining
//     coverers (a capability with exactly one coverer is forced);
//   * bound: |U(S)| + |uncovered| is a lower bound on the final union size,
//     because every uncovered capability has to be added and is not in U(S);
//   * incumbent: a cost-aware greedy, then redundancy burn.
// Exact for any primitive set and any cover size; no tables, no K_max.
// ---------------------------------------------------------------------------
class BranchBoundRounder
{
public:
  struct Result
  {
    std::vector<size_t> primitives;
    size_t size = 0;
    size_t union_popcount = 0;
    uint64_t weighted_cost = 0;
    bool found = false;
    bool exhausted = false; // true if the search was cut by the node cap
    size_t nodes = 0;
  };

  explicit BranchBoundRounder(std::vector<Words> masks, bool use_incumbent = true,
                              std::vector<uint64_t> weights = {})
      : masks_(std::move(masks)), use_incumbent_(use_incumbent), weights_(std::move(weights))
  {
    const size_t n = masks_.size();
    const size_t key_count = n == 0 ? 0 : masks_[0].size() * 64;
    if (weights_.size() < key_count) weights_.resize(key_count, 1);
    coverers_.assign(key_count, {});
    for (size_t bit = 0; bit < key_count; ++bit) {
      for (size_t p = 0; p < n; ++p) {
        if (test_bit(masks_[p], bit)) coverers_[bit].push_back(p);
      }
    }
  }

  Result solve(const Words &target, size_t node_cap = 1'000'000)
  {
    Result res;
    node_cap_ = node_cap;
    nodes_ = 0;
    exhausted_ = false;
    if (popcount_words(target) == 0) {
      res.found = true;
      return res;
    }
    // A capability no primitive covers makes the target uncoverable.
    for (size_t bit = 0; bit < coverers_.size(); ++bit) {
      if (test_bit(target, bit) && coverers_[bit].empty()) return res;
    }
    selected_.assign(masks_.size(), 0);
    target_bits_.clear();
    for (size_t bit = 0; bit < coverers_.size(); ++bit)
      if (test_bit(target, bit)) target_bits_.push_back(bit);
    best_cost_ = SIZE_MAX;
    best_count_ = SIZE_MAX;
    have_best_ = false;

    // Incumbent: cost-aware greedy over (uncovered gain / added capabilities).
    if (use_incumbent_) {
      std::vector<uint8_t> sel(masks_.size(), 0);
      Words uni(masks_[0].size(), 0);
      Words uncovered = target;
      while (popcount_words(uncovered) != 0) {
        size_t best = SIZE_MAX;
        double best_score = -1.0;
        for (size_t p = 0; p < masks_.size(); ++p) {
          if (sel[p]) continue;
          size_t g = 0, f = 0;
          for (size_t w = 0; w < masks_[p].size(); ++w) {
            g += (size_t)std::popcount(masks_[p][w] & uncovered[w]); // newly covered target
            f += (size_t)std::popcount(masks_[p][w] & ~uni[w]);      // capabilities added
          }
          if (g == 0) continue;
          const double score = (double)g / (double)(f == 0 ? 1 : f);
          if (score > best_score) {
            best_score = score;
            best = p;
          }
        }
        if (best == SIZE_MAX) break;
        sel[best] = 1;
        for (size_t w = 0; w < uni.size(); ++w) uni[w] |= masks_[best][w];
        for (size_t w = 0; w < uncovered.size(); ++w) uncovered[w] &= ~masks_[best][w];
      }
      if (popcount_words(uncovered) == 0) {
        Words u = union_of(sel);
        record(sel, u);
      }
    }

    Words uni(masks_[0].size(), 0);
    Words uncovered = target;
    dfs(uni, uncovered, 0, 0);
    res.exhausted = exhausted_;
    res.nodes = nodes_;
    if (!have_best_) return res;
    res.primitives = best_sel_;
    res.size = best_sel_.size();
    res.union_popcount = best_pop_;
    res.weighted_cost = best_cost_;
    res.found = true;
    return res;
  }

  size_t nodes_last() const { return nodes_; }


  uint64_t cost_of(const Words &u) const
  {
    uint64_t c = 0;
    for (size_t w = 0; w < u.size(); ++w) {
      uint64_t v = u[w];
      while (v) {
        const size_t b = w * 64 + (size_t)std::countr_zero(v);
        v &= v - 1;
        if (b < weights_.size()) c += weights_[b];
      }
    }
    return c;
  }

  static Words and_not(const Words &a, const Words &b)
  {
    Words out(a.size());
    for (size_t i = 0; i < a.size(); ++i) out[i] = a[i] & ~b[i];
    return out;
  }
  static Words and_words(const Words &a, const Words &b)
  {
    Words out(a.size());
    for (size_t i = 0; i < a.size(); ++i) out[i] = a[i] & b[i];
    return out;
  }
  Words union_of(const std::vector<uint8_t> &sel) const
  {
    Words u(masks_[0].size(), 0);
    for (size_t p = 0; p < sel.size(); ++p) {
      if (!sel[p]) continue;
      for (size_t w = 0; w < u.size(); ++w) u[w] |= masks_[p][w];
    }
    return u;
  }

  /// Record a complete cover, burning redundancies first: dropping a selected primitive whose
  /// capabilities are still provided by the others never enlarges the union and never raises the
  /// cost.
  void record(std::vector<uint8_t> sel, Words u)
  {
    bool changed = true;
    while (changed) {
      changed = false;
      for (size_t p = 0; p < sel.size(); ++p) {
        if (!sel[p]) continue;
        bool redundant = true;
        for (size_t bit = 0; bit < coverers_.size() && redundant; ++bit) {
          if (!test_bit(masks_[p], bit)) continue;
          bool other = false;
          for (size_t q : coverers_[bit]) {
            if (q != p && sel[q]) { other = true; break; }
          }
          if (!other) redundant = false;
        }
        if (redundant) {
          sel[p] = 0;
          changed = true;
        }
      }
    }
    u = union_of(sel);
    const uint64_t cost = cost_of(u);
    size_t count = 0;
    for (uint8_t v : sel) count += v;
    if (!have_best_ || cost < best_cost_ || (cost == best_cost_ && count < best_count_)) {
      have_best_ = true;
      best_cost_ = cost;
      best_pop_ = popcount_words(u);
      best_count_ = count;
      best_sel_.clear();
      for (size_t p = 0; p < sel.size(); ++p)
        if (sel[p]) best_sel_.push_back(p);
    }
  }

  void dfs(Words uni, Words uncovered, size_t count, uint64_t cost)
  {
    if (++nodes_ > node_cap_) { exhausted_ = true; return; }
    // Forced moves: an uncovered capability with a single remaining coverer must be taken.
    bool forced = true;
    while (forced) {
      forced = false;
      for (size_t bit : target_bits_) {
        if (!test_bit(uncovered, bit)) continue;
        size_t avail = 0, only = SIZE_MAX;
        for (size_t p : coverers_[bit]) {
          if (!selected_[p]) { ++avail; only = p; }
        }
        if (avail == 0) return; // dead end
        if (avail == 1) {
          selected_[only] = 1;
          for (size_t w = 0; w < uni.size(); ++w) uni[w] |= masks_[only][w];
          for (size_t w = 0; w < uncovered.size(); ++w) uncovered[w] &= ~masks_[only][w];
          ++count;
          cost = cost_of(uni);
          forced = true;
        }
      }
    }
    if (popcount_words(uncovered) == 0) {
      std::vector<uint8_t> sel = selected_;
      record(std::move(sel), uni);
      return;
    }
    // Bound: every uncovered capability adds its weight to the final union cost.
    uint64_t lb = cost;
    for (size_t bit : target_bits_)
      if (test_bit(uncovered, bit)) lb += weights_[bit];
    if (have_best_ && lb > best_cost_) return;
    // Branch on the most constrained uncovered capability.
    size_t branch_bit = SIZE_MAX, fewest = SIZE_MAX;
    for (size_t bit : target_bits_) {
      if (!test_bit(uncovered, bit)) continue;
      size_t avail = 0;
      for (size_t p : coverers_[bit])
        if (!selected_[p]) ++avail;
      if (avail < fewest) {
        fewest = avail;
        branch_bit = bit;
        if (avail <= 1) break;
      }
    }
    // Order the coverers by descending gain first (cheap, improves the incumbent early).
    std::vector<size_t> cand;
    for (size_t p : coverers_[branch_bit])
      if (!selected_[p]) cand.push_back(p);
    std::sort(cand.begin(), cand.end(), [&](size_t a, size_t b) {
      return popcount_words(and_words(masks_[a], uncovered))
             > popcount_words(and_words(masks_[b], uncovered));
    });
    for (size_t p : cand) {
      if (have_best_ && cost + 1 > best_cost_) break;
      selected_[p] = 1;
      Words nu(uni.size());
      for (size_t w = 0; w < nu.size(); ++w) nu[w] = uni[w] | masks_[p][w];
      Words nuu(uncovered.size());
      for (size_t w = 0; w < nuu.size(); ++w) nuu[w] = uncovered[w] & ~masks_[p][w];
      dfs(std::move(nu), std::move(nuu), count + 1, cost_of(nu));
      selected_[p] = 0;
      if (exhausted_) return;
    }
  }

  std::vector<Words> masks_;
  std::vector<std::vector<size_t>> coverers_;
  std::vector<uint8_t> selected_;
  std::vector<size_t> target_bits_;
  std::vector<size_t> best_sel_;
  uint64_t best_cost_ = UINT64_MAX;
  size_t best_count_ = SIZE_MAX;
  size_t best_pop_ = 0;
  bool have_best_ = false;
  size_t nodes_ = 0;
  size_t node_cap_ = 0;
  bool exhausted_ = false;
  bool use_incumbent_ = true;
  std::vector<uint64_t> weights_;
};

int main(int argc, char **argv)
{
  std::vector<std::string> structural_files;
  size_t synthetic_count = 20000;
  size_t max_k = 4;
  double thin_keep = 0.0;
  bool dump_matrix = false;
  size_t fuzz = 0;
  bool self_round = false;

  for (int i = 1; i < argc; ++i) {
    const std::string a = argv[i];
    if (a == "--structural" && i + 1 < argc) {
      structural_files.push_back(argv[++i]);
    } else if (a == "--synthetic" && i + 1 < argc) {
      synthetic_count = (size_t)std::stoull(argv[++i]);
    } else if (a == "--max-k" && i + 1 < argc) {
      max_k = (size_t)std::stoull(argv[++i]);
    } else if (a == "--fuzz" && i + 1 < argc) {
      fuzz = (size_t)std::stoull(argv[++i]);
    } else if (a == "--self-round") {
      self_round = true;
    } else if (a == "--dump-matrix") {
      dump_matrix = true;
    } else if (a == "--thin" && i + 1 < argc) {
      thin_keep = std::stod(argv[++i]);
    } else {
      std::fprintf(stderr, "unknown argument: %s\n", a.c_str());
      return 2;
    }
  }

  // ---- primitives -------------------------------------------------------
  auto [prim_names, prim_types] = trex::c_types::structural_types_for_all_primitive_c_types();
  std::printf("primitives: %zu\n", prim_names.size());

  // ---- real corpus ------------------------------------------------------
  std::vector<trex::StructuralType> corpus;
  std::vector<bool> corpus_synthetic;

  // A valid Index to stand in for POINTER_TO (the capability model only uses it as a flag).
  trex::Container<trex::StructuralType> pointer_scratch;
  const trex::Index dummy_pointer_index = pointer_scratch.insert(trex::StructuralType{});

  for (const std::string &path : structural_files) {
    std::ifstream f(path, std::ios::binary);
    if (!f) {
      std::fprintf(stderr, "cannot open %s\n", path.c_str());
      return 1;
    }
    std::string text((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    std::vector<trex::StructuralType> types
        = parse_structural_text(text, &dummy_pointer_index);
    for (trex::StructuralType &t : types) {
      corpus.push_back(std::move(t));
      corpus_synthetic.push_back(false);
    }
  }
  const size_t real_count = corpus.size();

  // ---- universe (two passes: intern keys, then build masks) --------------
  Universe universe;
  for (const trex::StructuralType &p : prim_types) collect_keys(p, universe);
  for (const trex::StructuralType &s : corpus) collect_keys(s, universe);
  std::printf("real structural types: %zu\n", real_count);
  std::printf("capability keys: %zu (%zu words)\n", universe.size(), universe.words());

  std::vector<Words> prim_masks;
  prim_masks.reserve(prim_types.size());
  for (const trex::StructuralType &p : prim_types) prim_masks.push_back(mask_of(p, universe));

  Words universe_mask(universe.words(), 0);
  for (const Words &m : prim_masks) universe_mask = or_words(universe_mask, m);

  if (dump_matrix) {
    for (size_t i = 0; i < prim_masks.size(); ++i) {
      std::printf("%2zu %-12s caps=%zu:", i, prim_names[i].c_str(), popcount_words(prim_masks[i]));
      for (size_t bit = 0; bit < universe.size(); ++bit)
        if (test_bit(prim_masks[i], bit)) {
          const Key &k = universe.keys()[bit];
          std::printf(" %d/%u/%zu", (int)k.kind, k.op, k.size);
        }
      std::printf("\n");
    }
    for (size_t i = 0; i < prim_masks.size(); ++i)
      for (size_t j = 0; j < prim_masks.size(); ++j)
        if (i != j && is_subset(prim_masks[i], prim_masks[j]))
          std::printf("dominated: %s <= %s%s\n", prim_names[i].c_str(), prim_names[j].c_str(),
                      same_bits(prim_masks[i], prim_masks[j]) ? " (equal)" : "");
    return 0;
  }

  if (self_round) {
    auto [pn, pt] = trex::c_types::structural_types_for_all_primitive_c_types();
    std::vector<Words> pm;
    for (const trex::StructuralType &p : pt) pm.push_back(mask_of(p, universe));
    ExactRounder prec(pn, pm, 6, {}, false);
    size_t bad = 0;
    for (size_t i = 0; i < pm.size(); ++i) {
      const ExactRounder::Result r = prec.solve_precise(pm[i]);
      const bool self = r.found && r.size == 1 && pm[r.primitives[0]][0] == pm[i][0];
      if (!self) {
        ++bad;
        std::printf("  primitive %s: precision round ->", pn[i].c_str());
        for (size_t rp : r.primitives) std::printf(" %s", prec.name_of(rp).c_str());
        std::printf(" (union %zu, own union %zu)\n", r.union_popcount, popcount_words(pm[i]));
      }
    }
    {
      size_t maxdeg = 0;
      double sum = 0;
      for (size_t bit = 0; bit < universe.size(); ++bit) {
        size_t n = 0;
        for (const Words &m : pm) if (test_bit(m, bit)) ++n;
        maxdeg = std::max(maxdeg, n);
        sum += (double)n;
      }
      std::printf("coverer degree: mean %.2f, max %zu\n", sum / (double)universe.size(), maxdeg);
    }
    std::printf("self-round (precision, full set): %zu of %zu primitives round to themselves\n",
                pm.size() - bad, pm.size());
    ExactRounder cnt(pn, pm, 6); // default: dominance-reduced (count objective)
    size_t bad_cnt = 0;
    for (size_t i = 0; i < pm.size(); ++i) {
      const ExactRounder::Result r = cnt.solve(pm[i]);
      const bool self = r.found && r.size == 1
          && cnt.reduced_masks()[r.primitives[0]] == pm[i];
      if (!self) ++bad_cnt;
    }
    std::printf("self-round (min count, reduced set): %zu of %zu primitives round to themselves\n",
                pm.size() - bad_cnt, pm.size());
    return 0;
  }

  // ---- fuzz: random capability targets, weighted objective --------------
  if (fuzz > 0) {
    std::vector<Words> prim_masks_f = prim_masks;
    ExactRounder tf(prim_names, std::move(prim_masks_f), 6, {}, false);
    std::vector<uint64_t> w(universe.size(), 1);
    if (std::getenv("BB_UNWEIGHTED") == nullptr)
      w[universe.find(Key{KeyKind::Pointer, 0, 0}).value_or(0)] = 1'000'000;
    BranchBoundRounder f(prim_masks, false, std::move(w));
    std::mt19937_64 rng(0xBEEFull);
    size_t mism = 0, max_nodes = 0, capped = 0;
    size_t bb_ns = 0, tbl_ns = 0, tbl_miss = 0, tbl_diff = 0, tbl_found = 0;
    double worst_density = 0;
    std::vector<double> densities = {0.02, 0.05, 0.10, 0.25, 0.50, 0.90, 1.0};
    for (double d : densities) {
      size_t d_nodes = 0, d_miss = 0, d_bbns = 0, d_tblns = 0;
      for (size_t n = 0; n < fuzz; ++n) {
        Words target(universe.words(), 0);
        for (size_t bit = 0; bit < universe.size(); ++bit) {
          const double u = (double)(rng() >> 11) / (double)(1ull << 53);
          if (u < d) set_bit(target, bit);
        }
        // keep only capabilities the primitives can cover
        for (size_t bit = 0; bit < universe.size(); ++bit)
          if (test_bit(target, bit) && !test_bit(universe_mask, bit)) clear_bit(target, bit);
        const auto q0 = std::chrono::steady_clock::now();
        const BranchBoundRounder::Result r = f.solve(target);
        const auto q1 = std::chrono::steady_clock::now();
        bb_ns += (size_t)std::chrono::duration_cast<std::chrono::nanoseconds>(q1 - q0).count();
        d_bbns += (size_t)std::chrono::duration_cast<std::chrono::nanoseconds>(q1 - q0).count();
        d_nodes += r.nodes;
        const auto s0 = std::chrono::steady_clock::now();
        const ExactRounder::Result tr = tf.solve_precise(target);
        const auto s1 = std::chrono::steady_clock::now();
        tbl_ns += (size_t)std::chrono::duration_cast<std::chrono::nanoseconds>(s1 - s0).count();
        d_tblns += (size_t)std::chrono::duration_cast<std::chrono::nanoseconds>(s1 - s0).count();
        if (tr.found) {
          tbl_found++;
          if (r.union_popcount != tr.union_popcount) tbl_diff++;
        } else {
          tbl_miss++;
          d_miss++;
        }
        if (r.nodes > max_nodes) { max_nodes = r.nodes; worst_density = d; }
        if (r.exhausted) capped++;
        if (r.found) {
          Words uni(universe.words(), 0);
          for (size_t p : r.primitives) uni = or_words(uni, prim_masks[p]);
          if (!is_subset(target, uni)) mism++;
        }
      }
      std::printf("  density %.2f: %zu targets, bb nodes %zu (mean %.2f), bb %.2f us, table %.2f us, "
                  "table miss %zu\n",
                  d, fuzz, d_nodes, (double)d_nodes / (double)std::max<size_t>(1, fuzz),
                  (double)d_bbns / 1000.0 / (double)std::max<size_t>(1, fuzz),
                  (double)d_tblns / 1000.0 / (double)std::max<size_t>(1, fuzz), d_miss);
    }
    std::printf("fuzz: %zu targets over %zu densities; cover mismatches %zu; max nodes %zu "
                "(density %.2f); cap hits %zu; table k<=6 miss %zu, differ %zu; bb %.2f us/type, table %.2f us/type\n",
                fuzz * densities.size(), densities.size(), mism, max_nodes, worst_density, capped,
                tbl_miss, tbl_diff,
                (double)bb_ns / 1000.0 / (double)(fuzz * densities.size()),
                (double)tbl_ns / 1000.0 / (double)(fuzz * densities.size()));
    return 0;
  }

  // ---- synthetic corpus: unions of random primitive subsets -------------
  {
    std::mt19937_64 rng(0xC0FFEEull);
    for (size_t n = 0; n < synthetic_count; ++n) {
      const size_t subset = 1 + (rng() % 4);
      Words uni(universe.words(), 0);
      for (size_t i = 0; i < subset; ++i) {
        uni = or_words(uni, prim_masks[(size_t)(rng() % prim_masks.size())]);
      }
      // Thin the observation: a real variable is only *observed* to perform some of the
      // operations its type supports, so drop capabilities at random.
      if (thin_keep > 0.0) {
        for (size_t bit = 0; bit < universe.size(); ++bit) {
          if (!test_bit(uni, bit)) continue;
          const double u = (double)(rng() >> 11) / (double)(1ull << 53);
          if (u > thin_keep) clear_bit(uni, bit);
        }
      }
      // A StructuralType can hold only one upper-bound size; keep the largest and drop the
      // rest so that the structural type and the mask stay in sync.
      size_t best_ub = 0;
      bool have_ub = false;
      for (size_t bit = 0; bit < universe.size(); ++bit) {
        if (!test_bit(uni, bit)) continue;
        const Key &k = universe.keys()[bit];
        if (k.kind != KeyKind::UpperBoundSize) continue;
        if (!have_ub || k.size > best_ub) { best_ub = k.size; have_ub = true; }
      }
      for (size_t bit = 0; bit < universe.size(); ++bit) {
        if (!test_bit(uni, bit)) continue;
        const Key &k = universe.keys()[bit];
        if (k.kind == KeyKind::UpperBoundSize && k.size != best_ub) clear_bit(uni, bit);
      }
      trex::StructuralType st;
      if (have_ub) st.upper_bound_size = best_ub;
      for (size_t bit = 0; bit < universe.size(); ++bit) {
        if (!test_bit(uni, bit)) continue;
        const Key &k = universe.keys()[bit];
        if (k.kind == KeyKind::CopySize) st.copy_sizes.insert(k.size);
        else if (k.kind == KeyKind::IntegerOp) st.integer_ops.insert({(trex::IntegerOp)k.op, k.size});
        else if (k.kind == KeyKind::BooleanOp) st.boolean_ops.insert({(trex::BooleanOp)k.op, k.size});
        else if (k.kind == KeyKind::FloatOp) st.float_ops.insert({(trex::FloatOp)k.op, k.size});
      }
      corpus.push_back(st);
      corpus_synthetic.push_back(true);
    }
  }

  // ---- samples ----------------------------------------------------------
  std::vector<Sample> samples;
  samples.reserve(corpus.size());
  for (size_t i = 0; i < corpus.size(); ++i) {
    Sample s;
    s.label = std::to_string(i);
    s.synthetic = corpus_synthetic[i];
    s.stype = corpus[i];
    s.target = mask_of(corpus[i], universe);
    for (size_t bit = 0; bit < universe.size(); ++bit) {
      if (!test_bit(s.target, bit)) continue;
      if (!test_bit(universe_mask, bit)) {
        const Key &k = universe.keys()[bit];
        if (k.kind == KeyKind::CopySize || k.kind == KeyKind::UpperBoundSize)
          s.needs_padding = true;
        else
          s.impossible = true;
      }
    }
    s.coverable = !s.impossible;
    samples.push_back(std::move(s));
  }

  // ---- baseline: upstream greedy rounding -------------------------------
  trex::Container<trex::StructuralType> stypes;
  std::vector<trex::Index> sample_index;
  sample_index.reserve(samples.size());
  for (const Sample &s : samples) sample_index.push_back(stypes.insert(s.stype));

  auto t0 = std::chrono::steady_clock::now();
  RoundingMap rounding;
  try {
    rounding = trex::round_up(stypes, prim_types, prim_names);
  } catch (const std::exception &e) {
    std::fprintf(stderr, "round_up threw: %s\n", e.what());
    return 1;
  }
  auto t1 = std::chrono::steady_clock::now();
  const double greedy_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

  // ---- exact solver -----------------------------------------------------
  // `exact` works on the dominance-reduced primitive set: the reduction preserves
  // minimum-cardinality covers, so it is the right reduction for the count objective.
  // `full` keeps every primitive: the reduction is *not* valid for the precision objective
  // (a dominated primitive can be the tighter one), so that objective needs the full set.
  ExactRounder exact(prim_names, prim_masks, max_k);
  ExactRounder full(prim_names, prim_masks, max_k, {}, /*reduce=*/false);
  std::printf("dominance reduction: %zu -> %zu primitives (dropped %zu)\n",
              exact.original_primitive_count(), exact.reduced_primitive_count(),
              exact.dropped_primitive_count());
  {
    std::printf("dropped primitives:");
    for (size_t i = 0; i < prim_names.size(); ++i) {
      bool kept = false;
      for (size_t r : exact.original_indices()) if (r == i) { kept = true; break; }
      if (!kept) std::printf(" %s", prim_names[i].c_str());
    }
    std::printf("\n");
  }
  {
    auto counts = exact.candidate_counts();
    std::printf("precomputed candidate subsets per size k (reduced):");
    for (size_t k = 0; k < counts.size(); ++k)
      std::printf(" k=%zu:%zu", k + 1, counts[k]);
    auto full_counts = full.candidate_counts();
    std::printf("\nprecomputed candidate subsets per size k (full)   :");
    for (size_t k = 0; k < full_counts.size(); ++k)
      std::printf(" k=%zu:%zu", k + 1, full_counts[k]);
    std::printf("\n");
  }
  {
    std::printf("full-set levels: k: candidates words min-union-cost\n");
    for (size_t k = 0; k < full.level_info().size(); ++k) {
      const auto info = full.level_info()[k];
      std::printf("  k=%zu: %8zu candidates, %6zu words, min union cost %llu\n", k + 1,
                  info.candidates, info.words, (unsigned long long)info.min_cost);
    }
  }

  std::unordered_map<size_t, ExactRounder::Result> memo;
  std::vector<ExactRounder::Result> results(samples.size());
  std::vector<ExactRounder::Result> full_results(samples.size());
  std::vector<ExactRounder::Result> prec_results(samples.size());
  Stats real_stats, synth_stats;
  size_t padding_samples = 0, impossible_samples = 0, truncated = 0;
  size_t prec_truncated = 0, prune_mismatches = 0, brute_mismatches = 0;

  // Diagnostics: is every target coverable by the *reduced* primitive set at all?
  {
    Words reduced_union(universe.words(), 0);
    for (const Words &m : exact.reduced_masks()) reduced_union = or_words(reduced_union, m);
    size_t not_covered_by_reduced = 0;
    for (const Sample &s : samples) {
      if (!s.coverable) continue;
      if (!is_subset(s.target, reduced_union)) not_covered_by_reduced++;
    }
    std::printf("diagnostic: targets not coverable by the reduced primitive set: %zu\n",
                not_covered_by_reduced);
  }

  // ---- pass B: bit-parallel greedy control ------------------------------
  BitGreedyRounder bit_greedy(prim_names, prim_masks, universe, universe.keys());
  std::vector<size_t> bit_sizes(samples.size(), 0);
  auto tb0 = std::chrono::steady_clock::now();
  for (size_t i = 0; i < samples.size(); ++i) {
    bit_sizes[i] = bit_greedy.solve(samples[i].target).size;
  }
  auto tb1 = std::chrono::steady_clock::now();
  const double bit_greedy_ms = std::chrono::duration<double, std::milli>(tb1 - tb0).count();

  // ---- pass C: exact solver, minimum-count objective (cold) -------------
  auto t2 = std::chrono::steady_clock::now();
  size_t debug_failures = 0;
  for (size_t i = 0; i < samples.size(); ++i) {
    const Sample &s = samples[i];
    if (!s.coverable) {
      if (s.impossible) impossible_samples++;
      continue;
    }
    if (s.needs_padding) padding_samples++;
    results[i] = exact.solve(s.target);
    if (!results[i].found) {
      truncated++;
      if (debug_failures < 3) {
        debug_failures++;
        const GreedyOutcome g
            = greedy_for(rounding, stypes.get_canonical_index(sample_index[i]));
        std::printf("\n[debug] sample %s: no cover found; greedy picked %zu primitive(s):",
                    s.label.c_str(), g.primitives);
        for (const std::string &n : g.names) std::printf(" %s", n.c_str());
        std::printf("\n");
      }
      continue;
    }
  }
  auto t3 = std::chrono::steady_clock::now();
  const double exact_cold_ms = std::chrono::duration<double, std::milli>(t3 - t2).count();

  // ---- pass D: exact solver, precision objective (cold) -----------------
  // The precision objective is solved on the *full* primitive set: the dominance reduction is
  // only valid for the count objective.
  auto tp0 = std::chrono::steady_clock::now();
  for (size_t i = 0; i < samples.size(); ++i) {
    const Sample &s = samples[i];
    if (!s.coverable) continue;
    full_results[i] = full.solve(s.target);
    prec_results[i] = full.solve_precise(s.target);
    if (!prec_results[i].found) prec_truncated++;
  }
  auto tp1 = std::chrono::steady_clock::now();
  const double prec_cold_ms = std::chrono::duration<double, std::milli>(tp1 - tp0).count();

  // ---- pass D2: verification of the precision query --------------------
  // (a) the pruned and the unpruned scan must agree (the prune relies on the per-level minimum
  //     cost being non-decreasing in the level size);
  // (b) the bit-parallel query must agree with a brute-force scan over every candidate.
  size_t verify_samples = 0;
  for (size_t i = 0; i < samples.size() && verify_samples < 200; ++i) {
    const Sample &s = samples[i];
    if (!s.coverable) continue;
    verify_samples++;
    const ExactRounder::Result unpruned = full.solve_precise(s.target, false);
    if (prec_results[i].primitives != unpruned.primitives) {
      prune_mismatches++;
      if (prune_mismatches <= 3)
        std::printf("\n[debug] sample %s: pruned and unpruned precision answers differ\n",
                    s.label.c_str());
    }
    const ExactRounder::Result brute = full.solve_precise_brute(s.target);
    if (brute.primitives != prec_results[i].primitives) {
      brute_mismatches++;
      if (brute_mismatches <= 3)
        std::printf("\n[debug] sample %s: bit-parallel and brute-force precision answers differ\n",
                    s.label.c_str());
    }
  }

  // ---- pass D3: branch and bound, same objective ------------------------
  // Exact without tables or K_max. Verified against the table solver: the objective value
  // (union size, then primitive count) must be identical on every sample.
  BranchBoundRounder bb(prim_masks);
  std::vector<BranchBoundRounder::Result> bb_results(samples.size());
  size_t bb_mismatch = 0, bb_worse_count = 0, bb_better_count = 0, bb_exhausted = 0;
  size_t prec_pointer_on_nonptr = 0, bb_pointer_on_nonptr = 0, prec_code_on_nocode = 0;
  size_t repo_pointer_on_nonptr = 0, count_pointer_on_nonptr = 0;
  size_t repo_unsigned = 0, bb_unsigned = 0, repo_float_leak = 0, bb_float_leak = 0;
  const size_t pointer_bit = universe.find(Key{KeyKind::Pointer, 0, 0}).value_or(0);
  const size_t code_bit = universe.find(Key{KeyKind::Code, 0, 0}).value_or(0);
  size_t bb_max_nodes = 0, bb_total_nodes = 0;
  std::vector<size_t> bb_worst;
  auto tq0 = std::chrono::steady_clock::now();
  for (size_t i = 0; i < samples.size(); ++i) {
    const Sample &s = samples[i];
    if (!s.coverable) continue;
    bb_results[i] = bb.solve(s.target);
    bb_total_nodes += bb_results[i].nodes;
    bb_max_nodes = std::max(bb_max_nodes, bb_results[i].nodes);
    if (bb_results[i].exhausted) bb_exhausted++;
    if (!bb_results[i].found) { bb_mismatch++; continue; }
    const ExactRounder::Result &ref = prec_results[i];
    if (bb_results[i].size != ref.size || bb_results[i].union_popcount != ref.union_popcount) {
      bb_mismatch++;
      if (bb_mismatch <= 5) {
        std::printf("\n[debug] sample %s: bb (%zu prims, %zu caps) vs table (%zu prims, %zu caps)\n",
                    s.label.c_str(), bb_results[i].size, bb_results[i].union_popcount,
                    ref.size, ref.union_popcount);
      }
    }
    // Does the selected union claim pouterness / code that the target never showed?
    {
      Words uni(universe.words(), 0);
      for (size_t p : bb_results[i].primitives) uni = or_words(uni, prim_masks[p]);
      const bool ptr = test_bit(uni, pointer_bit);
      const bool code = test_bit(uni, code_bit);
      if (ptr && !test_bit(s.target, pointer_bit))
        bb_pointer_on_nonptr++;
      if (code && !test_bit(s.target, code_bit))
        prec_code_on_nocode++;
    }
    {
      Words uni(universe.words(), 0);
      for (size_t rp : ref.primitives) uni = or_words(uni, full.reduced_masks()[rp]);
      const bool ptr = test_bit(uni, pointer_bit);
      if (ptr && !test_bit(s.target, pointer_bit))
        prec_pointer_on_nonptr++;
    }
    if (bb_results[i].size > ref.size) bb_worse_count++;
    if (bb_worst.size() < 5) bb_worst.push_back(i);
  }
  auto tq1 = std::chrono::steady_clock::now();
  const double bb_ms = std::chrono::duration<double, std::milli>(tq1 - tq0).count();
  std::printf("\nbb vs table precision: mismatch %zu, bb fewer prims %zu, bb more prims %zu, "
              "node cap hit %zu\n", bb_mismatch, bb_better_count, bb_worse_count, bb_exhausted);
  std::printf("bb search nodes: total %zu, max %zu, mean %.2f\n", bb_total_nodes, bb_max_nodes,
              (double)bb_total_nodes / (double)std::max<size_t>(1, samples.size()));
  std::printf("pointer primitive on non-pointer target: table %zu, bb %zu; code on non-code: %zu\n",
              prec_pointer_on_nonptr, bb_pointer_on_nonptr, prec_code_on_nocode);

  // Same search with no greedy incumbent: robustness check on the bound.
  BranchBoundRounder bb_noidx(prim_masks, false);
  size_t bb2_mismatch = 0, bb2_max_nodes = 0, bb2_total_nodes = 0;
  auto tr0 = std::chrono::steady_clock::now();
  for (size_t i = 0; i < samples.size(); ++i) {
    const Sample &s = samples[i];
    if (!s.coverable) continue;
    const BranchBoundRounder::Result r = bb_noidx.solve(s.target);
    bb2_total_nodes += r.nodes;
    bb2_max_nodes = std::max(bb2_max_nodes, r.nodes);
    if (!r.found || r.union_popcount != prec_results[i].union_popcount
        || r.size != prec_results[i].size)
      bb2_mismatch++;
  }
  auto tr1 = std::chrono::steady_clock::now();
  const double bb2_ms = std::chrono::duration<double, std::milli>(tr1 - tr0).count();
  std::printf("bb (no incumbent): mismatch %zu, nodes total %zu, max %zu, %.3f us/type\n",
              bb2_mismatch, bb2_total_nodes, bb2_max_nodes,
              samples.empty() ? 0.0 : bb2_ms * 1000.0 / (double)samples.size());

  // ---- pass D4: weighted objective (pointer over-coverage dominant) -----
  {
    std::vector<uint64_t> w(universe.size(), 1);
    w[pointer_bit] = 1'000'000;   // a spurious pointer breaks apply_to_structural_type
    w[code_bit] = 10'000;         // spurious is_code is a strong claim
    for (size_t bit = 0; bit < universe.size(); ++bit) {
      const Key &k = universe.keys()[bit];
      if (k.kind == KeyKind::FloatOp) w[bit] = 100;             // spurious float category
      else if (k.kind == KeyKind::ZeroComparable
               || k.kind == KeyKind::ObservedBoolean) w[bit] = 10;
      else if (k.kind == KeyKind::IntegerOp && trex::config().prefer_signed_integers_when_rounding
               && trex::is_signed_op((trex::IntegerOp)k.op) == std::optional<bool>(false))
        w[bit] = 2;                                             // unsigned when signed preferred
    }
    std::vector<uint64_t> wtab = w;
    BranchBoundRounder bbw(prim_masks, std::getenv("BB_NOIDX") == nullptr, std::move(w));
    ExactRounder tabw(prim_names, prim_masks, 6, wtab, false);
    size_t leaks = 0, mismatch = 0, max_nodes = 0, total_nodes = 0;
    uint64_t over_total = 0, count_total = 0;
    size_t w_float_leak = 0, w_unsigned = 0, w_verify = 0, w_mismatch = 0;
    std::vector<BranchBoundRounder::Result> bbw_results(samples.size());
    auto tw0 = std::chrono::steady_clock::now();
    for (size_t i = 0; i < samples.size(); ++i) {
      const Sample &s = samples[i];
      if (!s.coverable) continue;
      const BranchBoundRounder::Result r = bbw.solve(s.target);
      bbw_results[i] = r;
      total_nodes += r.nodes;
      max_nodes = std::max(max_nodes, r.nodes);
      Words uni(universe.words(), 0);
      for (size_t p : r.primitives) uni = or_words(uni, prim_masks[p]);
      for (size_t bit = 0; bit < universe.size(); ++bit)
        if (test_bit(uni, bit) && !test_bit(s.target, bit)) over_total++;
      count_total += r.size;
      if (test_bit(uni, pointer_bit) && !test_bit(s.target, pointer_bit)) leaks++;
      for (size_t p : r.primitives) {
        const std::string &n = prim_names[p];
        if (n == "Float" || n == "Double" || n == "LongDouble") {
          if (s.stype.float_ops.empty()) w_float_leak++;
          break;
        }
      }
      for (size_t p : r.primitives) {
        const std::string &n = prim_names[p];
        if (n == "UChar" || n == "UShortShort" || n == "UShort" || n == "Uint" || n == "ULong"
            || n == "UInt128" || n == "UInt256") { w_unsigned++; break; }
      }
      if (r.union_popcount != prec_results[i].union_popcount) mismatch++;

    }
    auto tw1 = std::chrono::steady_clock::now();
    const double bbw_ms = std::chrono::duration<double, std::milli>(tw1 - tw0).count();
    for (size_t i = 0; i < samples.size() && w_verify < 200; ++i) {
      const Sample &s = samples[i];
      if (!s.coverable) continue;
      ++w_verify;
      const BranchBoundRounder::Result r = bbw_results[i];
      const ExactRounder::Result t = tabw.solve_precise(s.target);
      if (t.found && (t.cost != r.weighted_cost || t.size != r.size)) {
        ++w_mismatch;
        if (w_mismatch <= 3)
          std::printf("[debug] weighted mismatch sample %s: bb (%llu,%zu) vs table (%llu,%zu)\n",
                      s.label.c_str(), (unsigned long long)r.weighted_cost, r.size,
                      (unsigned long long)t.cost, t.size);
      }
    }
    const size_t n_ok = std::max<size_t>(1, samples.size());
    std::printf("bb weighted: pointer leaks %zu, popcount differs from plain table %zu, "
                "nodes %zu (max %zu), %.3f us/type, mean over-coverage %.2f, mean prims %.3f\n",
                leaks, mismatch, total_nodes, max_nodes, bbw_ms * 1000.0 / (double)n_ok,
                (double)over_total / (double)n_ok, (double)count_total / (double)n_ok);
    std::printf("bb weighted leaks: float %zu, unsigned %zu; verified %zu samples, "
                "weighted mismatches %zu\n", w_float_leak, w_unsigned, w_verify, w_mismatch);
  }

  // ---- pass E: comparison ----------------------------------------------
  for (size_t i = 0; i < samples.size(); ++i) {
    const Sample &s = samples[i];
    if (!s.coverable) continue;
    const GreedyOutcome g = greedy_for(rounding, stypes.get_canonical_index(sample_index[i]));
    // Over-coverage: capabilities the selected set provides that the target does not require.
    auto over_coverage = [&](const std::vector<size_t> &sel) {
      Words uni(universe.words(), 0);
      for (size_t p : sel) uni = or_words(uni, prim_masks[p]);
      size_t over = 0;
      for (size_t bit = 0; bit < universe.size(); ++bit) {
        if (test_bit(uni, bit) && !test_bit(s.target, bit)) over++;
      }
      return over;
    };
    std::vector<size_t> repo_sel;
    for (const std::string &n : g.names) {
      for (size_t p = 0; p < prim_names.size(); ++p) {
        if (prim_names[p] == n) repo_sel.push_back(p);
      }
    }
    std::vector<size_t> exact_sel;
    for (size_t rp : results[i].primitives) exact_sel.push_back(exact.original_indices()[rp]);
    {
      Words uni(universe.words(), 0);
      for (size_t p : repo_sel) uni = or_words(uni, prim_masks[p]);
      if (test_bit(uni, pointer_bit) && !test_bit(s.target, pointer_bit))
        repo_pointer_on_nonptr++;
    }
    auto has_unsigned = [&](const std::vector<size_t> &sel) {
      for (size_t p : sel) {
        const std::string &n = prim_names[p];
        if (n == "UChar" || n == "UShortShort" || n == "UShort" || n == "Uint" || n == "ULong"
            || n == "UInt128" || n == "UInt256")
          return true;
      }
      return false;
    };
    auto has_float = [&](const std::vector<size_t> &sel) {
      for (size_t p : sel) {
        const std::string &n = prim_names[p];
        if (n == "Float" || n == "Double" || n == "LongDouble") return true;
      }
      return false;
    };
    const bool tgt_float = !s.stype.float_ops.empty();
    if (!tgt_float && has_float(repo_sel)) repo_float_leak++;
    if (!tgt_float && has_float(exact_sel)) bb_float_leak++;
    if (has_unsigned(repo_sel)) repo_unsigned++;
    if (has_unsigned(exact_sel)) bb_unsigned++;
    const size_t repo_over = over_coverage(repo_sel);
    const size_t exact_over = over_coverage(exact_sel);
    (s.synthetic ? synth_stats : real_stats)
        .add(g.primitives, bit_sizes[i], results[i].size, repo_over, exact_over);

    // Minimum-count cover over the full primitive set (apples-to-apples with the precision
    // objective, which is solved over the same set).
    std::vector<size_t> full_sel;
    for (size_t rp : full_results[i].primitives) full_sel.push_back(full.original_indices()[rp]);
    const size_t full_over = over_coverage(full_sel);
    {
      Words uni(universe.words(), 0);
      for (size_t p : full_sel) uni = or_words(uni, prim_masks[p]);
      if (test_bit(uni, pointer_bit) && !test_bit(s.target, pointer_bit))
        count_pointer_on_nonptr++;
    }
    (s.synthetic ? synth_stats : real_stats)
        .add_full(full_results[i].size, full_over, results[i].size);

    const ExactRounder::Result &prec = prec_results[i];
    if (!prec.found) continue;
    std::vector<size_t> prec_sel;
    for (size_t rp : prec.primitives) prec_sel.push_back(full.original_indices()[rp]);
    const size_t prec_over = over_coverage(prec_sel);
    (s.synthetic ? synth_stats : real_stats)
        .add_precise(prec.size, prec_over, prec.level, full_results[i].size, full_over, repo_over);
  }

  // Warm pass: memoised by target mask.
  auto t4 = std::chrono::steady_clock::now();
  for (size_t i = 0; i < samples.size(); ++i) {
    const Sample &s = samples[i];
    if (!s.coverable) continue;
    const size_t h = hash_words(s.target);
    auto it = memo.find(h);
    if (it == memo.end()) {
      memo.emplace(h, results[i]);
    }
  }
  auto t5 = std::chrono::steady_clock::now();
  const double memo_ms = std::chrono::duration<double, std::milli>(t5 - t4).count();

  // ---- report -----------------------------------------------------------
  std::printf("\n=== corpus ===\n");
  std::printf("samples                 : %zu (real %zu, synthetic %zu)\n", samples.size(),
              real_count, synthetic_count);
  std::printf("samples needing padding : %zu\n", padding_samples);
  std::printf("samples not coverable   : %zu\n", impossible_samples);
  std::printf("no cover within max_k    : %zu\n", truncated);
  std::printf("precision: no cover      : %zu\n", prec_truncated);
  std::printf("precision: verified      : %zu samples, prune mismatch %zu, brute mismatch %zu"
              " (both must be 0)\n",
              verify_samples, prune_mismatches, brute_mismatches);
  std::printf("distinct target masks    : %zu\n", memo.size());

  std::printf("repo-greedy pointer on non-pointer target: %zu; min-count on full set: %zu\n",
              repo_pointer_on_nonptr, count_pointer_on_nonptr);
  std::printf("unsigned primitive selected: repo %zu, exact-count %zu\n", repo_unsigned, bb_unsigned);
  std::printf("float primitive on non-float target: repo %zu, exact-count %zu\n",
              repo_float_leak, bb_float_leak);
  real_stats.print("real structural types");
  synth_stats.print("synthetic structural types");

  std::printf("\n=== time ===\n");
  std::printf("upstream greedy round_up : %8.3f ms  (%7.3f us/type)\n", greedy_ms,
              samples.empty() ? 0.0 : greedy_ms * 1000.0 / (double)samples.size());
  std::printf("bit-parallel greedy      : %8.3f ms  (%7.3f us/type)\n", bit_greedy_ms,
              samples.empty() ? 0.0 : bit_greedy_ms * 1000.0 / (double)samples.size());
  std::printf("exact solver (cold)      : %8.3f ms  (%7.3f us/type)\n", exact_cold_ms,
              samples.empty() ? 0.0 : exact_cold_ms * 1000.0 / (double)samples.size());
  std::printf("precision solver (cold)  : %8.3f ms  (%7.3f us/type)\n", prec_cold_ms,
              samples.empty() ? 0.0 : prec_cold_ms * 1000.0 / (double)samples.size());
  std::printf("exact solver (memo fill) : %8.3f ms  (%7.3f us/type)\n", memo_ms,
              samples.empty() ? 0.0 : memo_ms * 1000.0 / (double)samples.size());
  std::printf("branch and bound (cold)  : %8.3f ms  (%7.3f us/type)\n", bb_ms,
              samples.empty() ? 0.0 : bb_ms * 1000.0 / (double)samples.size());
  std::printf("cover bitmap table       : %zu words (%.1f KiB)\n", exact.table_words(),
              (double)exact.table_words() * 8.0 / 1024.0);

  // ---- stress: the whole universe as one target -------------------------
  {
    auto ts0 = std::chrono::steady_clock::now();
    BranchBoundRounder::Result bb_u = bb.solve(universe_mask, 5'000'000);
    auto ts1 = std::chrono::steady_clock::now();
    const double bb_us = std::chrono::duration<double, std::milli>(ts1 - ts0).count() * 1000.0;
    ExactRounder::Result tb_u = full.solve_precise(universe_mask);
    std::printf("stress (target = full universe): bb %s %zu prims / %zu caps, %zu nodes, %.1f us"
                " | table %s %zu prims / %zu caps\n",
                bb_u.found ? "found" : "MISS", bb_u.size, bb_u.union_popcount, bb_u.nodes, bb_us,
                tb_u.found ? "found" : "MISS", tb_u.size, tb_u.union_popcount);
  }

  return 0;
}
