# Prototype: exact vs. greedy type rounding

Two programs:

* `rounding_bench.cpp` — the original benchmark (greedy baseline, bit-parallel control, table
  solver over precomputed subsets). Output captured in `results.txt` / `results_maxk6.txt`.
* `rounding_bb.cpp` — the same corpus and objective plus the **branch-and-bound** search of
  `../type-rounding-algorithms.md` §4.4b (element branching, forced propagation). Adds
  `--dump-matrix`, `--self-round` and `--fuzz N`; `BB_UNWEIGHTED=1` drops the §4.6a weights.
  Output captured in `results_bb.txt`.

`rounding_bench.cpp` measures the gap between TRex's current type-rounding heuristic and two
**exact** solvers over the same capability model, using the repository's own primitive set and
the repository's own `trex::round_up` as the baseline:

* `ExactRounder::solve` — the **minimum-count** objective (the literal reading of TRex §3.3.5);
* `ExactRounder::solve_precise` — the **precision** objective: minimise the capabilities the
  cover provides beyond the target (over-coverage), tie-broken by the number of primitives
  (see `research/type-rounding-algorithms.md` §4.6).

## Build

```bat
research\prototype\build.bat
```

Compiles `src/trex/*.cpp` plus the benchmark with MSVC (`/std:c++20 /O2 /MD`). The sources are
compiled directly rather than linked against `build-dbg/trex_core.lib` because this machine's
Visual Studio install has `libcmt.lib` but no `libircmt.lib`, so `/MT` executables cannot link
here; with a complete CRT install, linking the pre-built static library also works.

## Run

```bat
research\prototype\rounding_bench.exe ^
  --structural tests\e2e\fixture.exe.trex.structural ^
  --structural tests\e2e\interproc.exe.trex.structural ^
  --synthetic 20000 --thin 0.65 --max-k 4
```

| Flag | Meaning |
|---|---|
| `--structural <file>` | Load real structural types from a `.trex.structural` dump (repeatable) |
| `--synthetic N` | Number of synthetic structural types to sample (default 20000) |
| `--thin P` | Probability that a sampled capability is actually *observed* (default 1.0) |
| `--max-k K` | Largest cover size for which the precomputed subset tables are built (default 4) |

Captured output of the run quoted in `research/type-rounding-algorithms.md` is in
`results.txt`; the same run with `--max-k 6` (which produces identical results) is in
`results_maxk6.txt`.

## What `rounding_bench.cpp` does

1. Builds the real primitive set with `trex::c_types::structural_types_for_all_primitive_c_types()`
   (25 primitives: the C built-ins minus `Void`/`WCharT`, plus `VoidPtr` and `Code`).
2. Flattens every structural type into a **capability bitset** (one bit per capability key:
   pointer/code/zero-comparable/boolean flags, copy sizes, upper-bound sizes, integer ops × size,
   boolean ops × size, float ops × size) — 292 keys for the C primitive set, i.e. 5 × 64-bit words.
3. Runs the **unmodified** upstream rounding (`trex::round_up`) over the corpus.
4. Runs a **bit-parallel re-implementation of the upstream greedy** (`BitGreedyRounder`), which
   mirrors `CapabilityVec::compare_expensiveness_to` and the delete-most-expensive-removable
   rule, but keeps capabilities in flat arrays instead of `std::map`. This is the control that
   separates an *algorithmic* difference from a *data-structure* difference: it reproduces the
   upstream primitive counts exactly on every sample.
5. Runs the **exact solver** (`ExactRounder`): all `C(n,k)` subsets of the primitive set are
   precomputed for `k ≤ max_k`, together with a per-capability bitmap of the candidates that
   cover it; a query ANDs the bitmaps of the target's capabilities.
   * `solve` stops at the first level with a non-empty AND → the minimum cover size.
   * `solve_precise` scans the levels and keeps the cover with the smallest union (the
     over-coverage objective). Because `over-coverage(T,S) = |U(S)| − |T|`, the objective is a
     property of the candidate alone, so only the *order* of the candidates inside a level
     depends on it.
6. Reports primitive-count histograms, how often the upstream greedy is above the optimum,
   over-coverage (capabilities provided beyond what the target requires), and wall-clock time per
   algorithm.

## Two primitive sets, and why

The solver runs twice: once on the **dominance-reduced** primitive set (18 primitives) and once
on the **full** set (25). The reduction (drop a primitive whose capabilities are contained in
another's) preserves the *minimum count* but not the *tightest* cover, so the precision
objective must be solved on the full set — solving it on the reduced set yields covers with
3.9 more over-covered capabilities per type, i.e. worse than the upstream greedy. The benchmark
prints both so the difference stays visible.

## Verification

* `precision: prune mismatch` — the early-exit scan and the full scan must agree (0 expected).
* `precision: brute mismatch` — the bit-parallel query and a brute-force scan over every
  precomputed candidate must agree (0 expected).
* `INVARIANT precision over-coverage > greedy's` — the greedy's cover is a feasible solution of
  the precision instance, so an exact solver can never be worse (0 expected). This is the check
  that exposed the dominance-reduction artefact.
* `full-set min count above reduced-set min count` — the reduction must not change the minimum
  count (0 expected).

## Notes / caveats

- The benchmark reads `.trex.structural` dumps with its own small parser
  (`parse_structural_text`) rather than the repository's `trex::parse_serializable_structural_types`:
  that header API does not link from an outside translation unit (the definition of
  `detail::parse_serialize_impl` lives only in `src/trex/serialize_structural.cpp` and is never
  explicitly instantiated for the free function — see the research note, appendix A).
- `POINTER_TO` is recorded as a flag with a placeholder index: the capability model only uses
  `pointer_to.has_value()`, so the pointee identity is irrelevant for rounding.
- The synthetic corpus is a *model* of observed behaviour (union of 1–4 random primitives, then
  random thinning of the capabilities), not ground truth. The real corpus is small; the synthetic
  corpus exists to give the comparison statistical weight, and the real corpus is the sanity check
  that the two agree on realistic inputs.
