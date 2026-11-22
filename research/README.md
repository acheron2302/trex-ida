# research/

Research notes on **TRex's type rounding** — the phase that turns a recovered *structural type*
(the behaviours a binary was observed to exhibit for a variable) into a **union of C primitive
types**.

| File | Contents |
|---|---|
| [`type-rounding-algorithms.md`](type-rounding-algorithms.md) | The main note: the problem as implemented here, five concrete weaknesses of the current algorithm, a survey of the relevant literature (every citation fetched and checked), a specified replacement algorithm, and measurements from a prototype. |
| [`prototype/`](prototype/) | The prototypes that produced the measurements: `rounding_bench.cpp` runs this repository's own `trex::round_up` unmodified next to an exact minimum-cover solver over the same capability model; `rounding_bb.cpp` adds the branch-and-bound search of note §4.4b and its verification modes. See [`prototype/README.md`](prototype/README.md) to build and run them; [`prototype/results.txt`](prototype/results.txt) and [`prototype/results_bb.txt`](prototype/results_bb.txt) are the captured outputs. |

## Headline findings

1. **The current algorithm does not compute what the paper defines.** TRex §3.3.5 defines type
   rounding as finding *the smallest subset* of primitives forming a supertype of the input;
   the implementation's elimination greedy returns an *inclusion-minimal* cover, which is not
   always minimum-cardinality. Measured: 6.25 % of sampled types get a strictly larger union
   than necessary, and the overall primitive count is 3.1 % above the optimum.
2. **The cost is dominated by the data structure, not the search.** `CapabilityVec` keeps
   capabilities in `std::map`s and copies them per primitive per type: ≈ 1.4 ms per type
   measured. A bit-parallel re-implementation of the *same* algorithm over flat arrays is
   29 µs per type and reproduces the upstream output exactly.
3. **Exact is also fast, because the primitive set is fixed.** Precomputing all `C(n, k)`
   subsets of the primitive set once per binary, plus a per-capability bitmap of the candidates
   covering it, makes an *exact* minimum-cover query cost 2.0 µs per type (0.27 µs memoised),
   and the precision objective 21 µs — 68× faster than the current implementation while
   returning a provably optimal union.
4. **A GPU is a wrong device for this.** The instances are tiny (~5 words wide) and there are
   millions of them; the parallelism to exploit is across types, and the transferable idea from
   the GPU covering-problem literature is the word-parallel layout, not the algorithm.
5. **The objective is stated explicitly, and the weights are part of it.** The note defines the
   precision objective (minimise over-coverage, tie-break on fewer primitives) and shows it is
   computable with the *same* precomputed tables, because `over-coverage(T,S) = |U(S)| − |T|`:
   the objective is a property of the cover alone. Measured on the synthetic corpus, the count
   optimum and the precision optimum differ on 0.15 % of types and by 0.02 over-covered
   capabilities. With uniform weights, though, both exact objectives emit a `VoidPtr` for 9.4 %
   of non-pointer types, which `apply_to_structural_type` rejects; §4.6a gives the required
   per-capability weight table (pointer dominant, then float/code categories).
6. **Branch and bound beats the precomputed table** (§4.4b, verified 2026-11-13): element-based
   branching with forced propagation is exact in 4.4 µs/type against the table's 10.3 µs/type,
   needs no 0.5 MiB table, and has no `K_max` cap. A whole-universe target needs 18 primitives
   and is simply missed at `K_max = 4`.
7. **The dominance reduction is a trap.** Dropping primitives whose capabilities are contained in
   another's preserves the minimum *count* but not the *tightest* cover: solving the same
   objective over the reduced set (18 primitives) gives 3.9 more over-covered capabilities per
   type than over the full set (25). The precision objective must use the full primitive set.

## Corrections to the earlier chat in this repository

The previous conversation cited several sources without checking them. Verified corrections are
in §3.5–3.6 of the main note; the short version:

* `https://arxiv.org/html/2608.24955v1` is a decompilation **survey**, not CuLifter. CuLifter is
  <https://arxiv.org/abs/2604.27486>.
* RecStruct's "TRex does not model nesting" is contradicted by TRex §3.1/§3.3.6 and by
  RecStruct's own table (TRex: 89–93 % nesting precision, ≤ 0.94 % recall — the gap is recall).
* The classical `H_n` guarantee is for the *add*-greedy; TRex uses an *elimination* greedy, so it
  does not transfer — and Feige (1998) shows no polynomial algorithm beats `ln n` by more than
  `O(log log n)` anyway. Approximating better is a dead end; solving exactly is not.
