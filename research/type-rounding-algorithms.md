# Better type rounding for TRex — research note

**Scope.** TRex's Phase 5 ("type rounding") turns a *structural type* — the set of behaviours a
binary was observed to exhibit for one variable — into a **union of C primitive types**. This note
(a) states the problem exactly as it is implemented in this repository, (b) identifies five
concrete weaknesses of the current algorithm, (c) surveys the literature that is relevant to
fixing them (every citation below was fetched and checked), (d) specifies a better algorithm,
and (e) reports measurements from a prototype that implements it.

**Method.** The analysis is grounded in this repository's code (`src/trex/type_rounding.cpp`,
`src/trex/c_types.cpp`, `include/trex/inference_config.hpp`) and in the upstream Rust source it
ports (`third_party/trex/trex/src/type_rounding.rs`). The measurements come from
`research/prototype/rounding_bench.cpp`, which runs the repository's own `trex::round_up`
unmodified next to an exact solver over the same capability model.

**Verification status (2026-11-13).** This note was re-checked by rebuilding both prototypes,
reproducing every measurement below bit-for-bit, and testing the recommended search against an
alternative exact solver (depth-first branch and bound over capabilities). Outcome: the problem
statement and the lemmas are sound, and the original recommendation (§4.4a) is exact — but it is
dominated on speed, memory and applicability by the branch-and-bound now recommended in §4.4b;
the description of the dominance reduction in §4.3 gets the dropped primitives wrong and
understates the rule's cost; and the objective as originally specified (unit weights) **breaks
the pointerness invariant on 9.4 % of sampled types** (§4.6a). All corrections are marked
**[corrected 2026-11-13]** and the revised measurements are in §5.4.

**A note on the previous conversation.** The earlier chat in this repository cited several
references without checking them. Three are corrected here, with the verified replacements:
see §3.6, and §3.5 for the set of commonly cited results that could not be verified at all.

---

## 1. The problem as implemented here

### 1.1 Where it lives

| Piece | Location |
|---|---|
| Rounding pass | `src/trex/type_rounding.cpp` → `round_up_impl` (public wrapper `round_up`, `round_up_to_c_types`) |
| Capability model | `src/trex/type_rounding.cpp` → `CapabilityVec` (anonymous namespace; **not** exposed in a header) |
| Primitive set | `src/trex/c_types.cpp` → `c_types::structural_types_for_all_primitive_c_types()` |
| Post-rewrites | `round_up_to_c_types`: undefined-N → integer, signed/unsigned collapse |
| Upstream original | `third_party/trex/trex/src/type_rounding.rs` (`round_up`, `CapabilityVec`) |

### 1.2 The capability model

`CapabilityVec` flattens a `StructuralType` into capability counts:

* 4 scalar flags — `is_pointer`, `is_code`, `zero_comparable`, `observed_boolean`;
* `cap_upper_bound_sizes` — keyed by `(size, 0)` (the second component is always 0; it is an
  artefact of the port's key type);
* `cap_copy_sizes` — keyed by size;
* `cap_integer_ops` — keyed by `(IntegerOp, size)`;
* `cap_boolean_ops` — keyed by `(BooleanOp, size)`;
* `cap_float_ops` — keyed by `(FloatOp, size)`.

The **allowed primitive set** has 25 entries: the C built-ins minus `Void` and `WCharT`, plus
`VoidPtr` and `Code`. For the default configuration the universe of distinct capability keys is
**292**, i.e. **5 × 64-bit words** (measured, §5).

Containment is *multi-set* containment: `is_smaller_type_than` compares per-key **counts**, and
the union of the selected primitives accumulates counts. This matters for one thing only: a
capability provided by two selected primitives survives the removal of one of them.

### 1.3 The current algorithm

`round_up_impl` does the following, per structural type:

1. `initial_vec` = the union of **all** allowed primitives (the "universe").
2. If the type's capabilities are not inside that universe, the *copy sizes* and *upper-bound
   sizes* that no primitive supports are emitted as `padding[N]` entries and removed from the
   target.
3. The primitives are sorted by **expensiveness**
   (`compare_expensiveness_to`: a lexicographic comparison over
   `is_pointer, is_code, [unsigned-only integer ops], zero_comparable, observed_boolean,
   upper-bound sizes, copy sizes, integer ops, boolean ops, float ops`, each compared by the
   number of distinct capabilities in that class).
4. Iterating **most-expensive first**, a primitive is *deleted* if removing its capabilities from
   the running union still leaves the target covered; otherwise it is *kept* and appears in the
   rounded type.
5. The surviving union is normalised and written back into the structural type.

This is an **elimination (reverse-delete) greedy**, not the classical add-greedy. The upstream
paper's Appendix C describes the same algorithm (cost of a primitive = number of "on" bits in its
row of `A`; delete the most expensive removable one), and the upstream Rust source comments that
it is "not necessarily optimal" and that it is expected to be close because "the matrix has very
few overlaps" (verified in `third_party/trex/trex/src/type_rounding.rs`).

### 1.4 What the upstream paper says

TRex (USENIX Security '25) §3.3.5 states that type rounding is NP-hard, by reduction from Set
Cover: "if we transform each set into a primitive type, with a structural type representation
that has the relevant elements represented as observable behaviors, then finding the Set Cover is
equivalent to performing a type rounding", and that "our greedy approximation algorithm … is
both performant and produces sufficiently good results". Appendix C gives the algorithm above.
The paper gives **no approximation-ratio bound for its own greedy** and **no isolated study of
rounding quality** — the evaluation scores end-to-end type output.

### 1.5 What the objective actually is (and is not)

The paper's objective is *behavioural minimality*, not source-type fidelity: "TRex picks uint32_t
since that is the most precise primitive available that is consistent with the only observed
operation" (§5.1). The implementation's ordering plays a second, unstated role: it prefers
*cheap-looking* primitives (fewer capability kinds, signed over unsigned when
`prefer_signed_integers_when_rounding` is set). So the de-facto objective is a blend of

* **roundness** — how many primitives end up in the union, and
* **precision** — how many capabilities the union provides that the target never required
  (over-coverage).

§5.2 measures both, and — this is the correction the earlier version of this note got wrong —
they do **not** pull against each other. Over the *same* primitive set, the minimum-count cover
is also nearly precision-optimal: mean over-coverage 16.23 for the minimum-count solution
against 16.21 for the precision optimum, with 0.002 extra primitives per type. The 20.09 that
this note originally reported for the "minimum-count" solution was an artefact of the
dominance reduction (§4.3), which removes precisely the primitives that make a cover tighter.
What the current greedy loses is not a *trade-off* between roundness and precision — it loses on
**both** axes (2.022 primitives and 17.65 over-covered capabilities, against 1.961 and 16.21 for
the exact precision optimum). Any replacement must still choose an objective deliberately, but
the choice is worth 0.02 capabilities per type here, not 2.44.

---

## 2. Findings: five concrete weaknesses

**W1 — The covers are not minimal.** The elimination greedy leaves 6.25 % of sampled types with a
strictly larger union than necessary (mean 2.022 vs 1.959 primitives on the synthetic corpus,
§5.2). Real binaries in the sample were too simple to expose this (all 32 real types round to a
single primitive either way), but the gap is structural, not accidental: the greedy decides the
*deletion order* before it knows what must be kept.

Terminology matters here, because the difference is easy to miss: the greedy returns an
**inclusion-minimal** cover (no single primitive can be removed any more) but not necessarily a
**minimum-cardinality** cover (no smaller cover exists). TRex §3.3.5 defines the task as finding
"the smallest subset of primitives that, when unioned, form a supertype of the input type" —
i.e. minimum-cardinality — so the implementation does not compute what the paper defines.

**W2 — "Expensiveness" is a proxy, not an objective.** `compare_expensiveness_to` orders
primitives by how many capability kinds they carry. That is a reasonable heuristic for *which
primitive to sacrifice first*, but it is not the objective the phase claims to optimise, and the
implementation never states which one it is optimising. The deletion order it induces is what
makes the result lose on both axes (§1.5): the greedy ends at 2.022 primitives / 17.65
over-covered capabilities, the exact solver at 1.961 / 16.21.

**[new 2026-11-13]** The ordering carries one load-bearing side effect that no document
mentions: `cap_is_pointer` is the first comparison key and the loop deletes from the expensive
end, so the greedy always tries to drop `is_pointer` first. That is why the greedy never emits a
pointer for a non-pointer type, which `CapabilityVec::apply_to_structural_type` requires (it
throws otherwise). A replacement that optimises a *different* objective loses the property
silently — measured at 9.4 % of sampled types (§4.6a).

**W3 — Padding is decided outside the optimisation.** `padding[N]` entries are added *before* the
greedy runs, for copy/upper-bound sizes that no primitive supports. The trade-off "cover this
size with a bigger primitive instead of padding" is never explored, and padding is not counted in
the objective, so the optimizer is free to spend a primitive on a capability that padding could
have covered.

**W4 — The data structure dominates the cost.** `CapabilityVec` stores capabilities in
`std::map<key, uint64_t>` and every `add`/`sub` copies whole maps. Per type, the pass performs
≈ 25 primitives × 2 map operations over ≈ 292 keys, i.e. thousands of node allocations per
variable. Measured: **≈ 1.4 ms per type** for the repository's `round_up` (§5.2). A bit-parallel
re-implementation of the *same* algorithm over flat arrays is **29.3 µs per type** — 49× faster
with identical output (the control reproduces the upstream primitive counts exactly on all
20 032 samples). This is the single largest, lowest-risk win available.

**W5 — Identical work is repeated.** Nothing is memoised. In the synthetic corpus 18 223 of
20 032 capability masks are distinct, so memoisation is worth little *there* — but real binaries
contain many variables with identical observed behaviour, and TRex's own pipeline re-runs
rounding over the whole type container in one call, so a per-mask cache is trivially addable and
can only help.

---

## 3. What the literature offers

Every source in this section was fetched and checked; the bibliography (§8) lists URLs, and each
entry states the one claim it supports.

### 3.1 The approximation side: a better *greedy* is not the answer

* Chvátal (1979) proves the greedy heuristic's value is within a logarithmic factor of the
  optimum, for weighted set covering.
* Feige (1998, JACM; STOC'96 version) shows a threshold of ln n: **no polynomial-time algorithm
  can beat the greedy's approximation ratio by more than O(log log n)** under standard
  assumptions. Slavík (1997) sharpens the greedy's ratio to ln n − ln ln n + Θ(1).
* Consequence: **approximating better is a dead end.** The only way to a *strictly* better
  rounded type is to solve the instance exactly (or to change the objective, §4.6). Hassin &
  Levin (2005) and Levin & Yovel (2009) show that "regret"-style greedy modifications and
  non-oblivious local search improve the *ratio* on restricted instances — useful only as a
  refinement step on top of an exact solver, which is cheaper to obtain here.

Note this cuts against a common misconception: the classical H_n guarantee applies to the
*add*-greedy; TRex uses an *elimination* greedy, so that guarantee does not transfer to it.

### 3.2 The exact side

* **ILP.** The problem is exactly `min 1ᵀx s.t. Ax ≥ b, x ∈ {0,1}` with ~25 columns and ≤ 292
  rows. SCIP (Achterberg 2009) is a mature, open-source branch-and-cut solver for exactly this
  shape. With a greedy incumbent and an LP bound, such instances are solved in milliseconds —
  but *per type*, a heavyweight solver is the wrong tool for millions of types (§4.4 gives the
  alternative that exploits the *fixed* primitive set).
* **Branch-and-bound with good bounds.** Caprara, Fischetti & Toth (1999) is the reference
  implementation: a Lagrangian relaxation gives both a primal incumbent and a dual bound that
  drives the search. For our instance sizes the dual bound is the interesting part: it gives a
  *proof* of optimality that a pure greedy can never provide.
* **Kernelisation.** Nemhauser, Trotter & Wolsey (1974) give the reduction rules for set
  covering ("crowded" elements, dominated sets, forced sets). Applied to the primitive set this
  is exactly the "dominance reduction" in §4.3: it removes 7 of the 25 primitives in this
  repository's default configuration. **Caveat:** the dominated-set rule is stated for
  *minimum-cardinality* covers; it is not value-preserving for a secondary objective that
  rewards tight covers, and using it with the precision objective costs 3.9 over-covered
  capabilities per type (§4.3, §5.2).
* **Dual bounds.** Fisher & Kedia (1990) and Chvátal (1979) both use LP duality to bound the
  optimum from below. A cheap dual-ascent bound would let the implementation *prove* that the
  greedy's answer is optimal for most types, and search only for the rest. (With the objective
  of §4.6 the search is an enumeration anyway, so a dual bound has nothing to prove: the
  enumeration *is* the proof.)
* **Exponential exact algorithms — but parameterised on the wrong axis.** Measure-and-conquer
  results (van Rooij & Bodlaend  er, STACS 2008) give `O(1.5134^n)`-style algorithms for a Set Cover
  modelling of Dominating Set, where `n` is the *universe* size — hopeless at `n ≈ 292`. The
  algorithms that are relevant here are parameterised by the number of **sets**: Nederlof (ESA
  2016) states the standard `O*(2^m)` DP over the `m` sets (and cites a `O*(2^{0.3399m})`
  variant for the related partition problem), and the Set Cover Conjecture (Krauthgamer &
  Trabelsi) frames why the base-2 in `m` is the barrier. With `m = 25`, the `m`-axis is small
  enough to enumerate outright — which is exactly what §4.4a does. This is the single most
  important lesson from the set-cover literature for this problem:
  **parameterise by sets, not by capabilities.**

  **[corrected 2026-11-13]** "Small enough to enumerate" is true but not the tightest use of the
  parameter. `2^25` is the *bound*; the instances actually explored are far smaller, because the
  coverer degree of a capability is 1.73 on average, so a depth-first search with forced
  propagation settles a type in a few nodes (§4.4b, §5.4). The right formulation is the one the
  exact-cover literature has always used for small set families: branch on the most constrained
  *element* (Knuth 2000; Demirović et al. 2016), not over subset sizes. Enumeration of the whole
  `\binom{P}{k}` lattice is the special case where no propagation fires.

### 3.3 The parallel / GPU side: right technique, wrong shape

* Blelloch, Peng & Tangwongsan (2011) parallelise the greedy with the MaNIS abstraction
  (linear work, polylogarithmic depth). This parallelises *one large* Set Cover instance.
* Yamout et al. (2022) solve minimum vertex cover exactly on GPU with branch-and-reduce.
  Vertex cover is a covering problem over a graph; the transferable part is the *data layout*
  (per-thread-block stacks, degree arrays), not the algorithm.
* Dhulipala et al. (2024) and Grunau et al. (2020) give fast parallel/local set cover, but both
  target *one huge instance* or *distributed* settings.

**For TRex the shape is the opposite**: ~10⁵–10⁶ *tiny independent instances* (one per
variable), each over a *fixed* set of 25 primitives, each solvable in microseconds. The
conclusion is therefore that **the parallelism to exploit is across types, not within one
instance**, and that a GPU is the wrong device: at 25 primitives × 292 capabilities a single
instance is ~5 words wide, far below the width of a GPU warp, so a GPU kernel would be dominated
by launch and memory overhead. What *is* worth porting from the GPU literature is the
**bitset-over-words layout**, which is precisely what the prototype does on the CPU.

### 3.4 What binary type inference itself offers

The most useful finding of the literature survey: **no other system performs a union-of-primitives
rounding step at all.** TIE (NDSS'11) outputs a *lattice interval* (an upper and a lower bound)
and lets the analyst pick; OSPREY (S&P'21) picks the *most probable* nominal type; TYGR
(Sec'24) classifies over a fixed type *vocabulary*; Retypd (PLDI'16) resolves sketches to C types
with explicitly heuristic policies ("union vs generic type", "specialisation"); TypeForge
(S&P'25) synthesises candidate composite declarations and then *selects* the best fit;
Dolgova & Chernov (WCRE'08) iterate over a lattice of primitive types to pick the most specific
one. TRex's Phase 5 is novel in kind, so there is no prior objective to copy — but there are
three transferable ideas:

1. **TIE's conservativeness/precision metric pair** gives a *vocabulary* for scoring a rounded
   type: how much unobserved behaviour the type admits (conservativeness) versus how close it is
   to the observations (precision). That is exactly the pair of axes §1.5 measures, and it is
   what the objective of §4.6 optimises.
2. **Retypd's policy split** — union vs. generic type — is a precedent for making the
   union-vs-single-primitive decision *explicit and configurable* rather than an artefact of
   deletion order.
3. **OSPREY's probabilistic criterion** suggests an alternative objective: prefer the type a
   compiler would most likely have produced (learned from a corpus), rather than the smallest
   union. That is a *weighted* set-cover objective (§4.6).

Two structural facts matter for scope: TRex's own §3.1/§3.3.6 state that it *does* support
aggregate and recursive types, and RecStruct (Sec'26) — which uses stack-driven union-find for
nested struct recovery — measures TRex at 89–93 % precision but ≤ 0.94 % recall on nesting
recognition, i.e. the gap is **recall** (no inter-procedural propagation), not a missing feature.
BinSub (SAS'24) is the reference for the lattice/join formulation of the *merge* step, and
CuLifter (arXiv:2604.27486) is the reference for constraint-propagation type recovery on GPU
binaries.

### 3.5 Claims that could not be verified

Several results are commonly attributed to this problem area. Each of the following was searched
for and **not** confirmed against a primary source, so none of them is used as a load-bearing
claim anywhere in this note:

* Nemhauser & Ullmann, *Set covering problems: a survey* (1982) — the classic reference for the
  crown/"crowded element" reduction rules. The publisher page does not resolve and no copy was
  located. (The reduction rules used in §4.3 are instead cited to Nemhauser, Trotter & Wolsey
  1974, which was verified, and to the Caprara–Fischetti–Toth survey, which was verified.)
* Wolsey, *Dual-ascent heuristics for set covering* (1981) — could not be fetched. The
  dual/Lagrangian-bound technique used in §4.5 is instead cited to the verified Fisher & Kedia
  (1990) and to the verified Caprara–Fischetti–Toth survey.
* "Gabow's `O(1.5^n)` algorithm for set cover" — could not be found in the literature; the
  closest verified statements are the `O*(2^m)`-in-the-number-of-sets results of Nederlof (ESA
  2016) and the `O(mn2^n)`-in-the-universe result of Fomin et al. quoted by Krauthgamer &
  Trabelsi. Treat the Gabow attribution as unconfirmed.
* FPT branching numbers for set cover (`1.4656^k`, `1.5672^k`) — the `1.4656^k` figure traces
  to *Vertex Cover*, not set cover; set cover parameterised by solution size is the dual of
  Hitting Set and is not expected to admit such bounds. No verified primary source was found, so
  this note makes no FPT claim.

### 3.6 Corrections to the earlier chat's citations

| Claim in the earlier chat | Verified reality |
|---|---|
| "CuLifter: https://arxiv.org/html/2608.24955v1" | That arXiv id is *"The Evolution of Binary Decompilation in the Modern Era"* (a survey). CuLifter is **arXiv:2604.27486** (Zhao, Pu, Jeong, Ahn, Kim; ASPLOS 2026). |
| "RecStruct shows TRex does not model nesting" | The sentence is verbatim in RecStruct §4.2, but it contradicts TRex §3.1/§3.3.6; RecStruct's own Table 4 gives TRex 89–93 % nesting *precision*. The real gap is recall. |
| "Greedy set cover has an O(log n) guarantee, so we can improve the ratio" | The classical guarantee is for the *add*-greedy. TRex uses an *elimination* greedy, so the guarantee does not transfer; and Feige (1998) shows no polynomial algorithm can beat ln n by more than O(log log n) anyway. |

---

## 4. Recommended algorithm

### 4.1 Overview

Keep the phase boundary and the output contract ("a union of allowed primitives, plus padding
entries"); replace the *search* and the *representation*.

**Definitions.** The capability universe $U$ and the allowed primitive set $P$ are fixed once per
binary (§4.2); for a structural type $t$, let $T_t \subseteq U$ be the set of capabilities
observed for it. Throughout, $\lvert \cdot \rvert$ denotes cardinality and $\setminus$ set
difference.
$$
\begin{aligned}
P &:= \{\, p_1, \dots, p_{25} \,\}
   && \text{the allowed primitive set} \\[2pt]
U &:= \{\, f_1, \dots, f_m \,\},\quad m = 292
   && \text{the capability universe (one key per capability)} \\[2pt]
A_p &\subseteq U \quad (p \in P)
   && \text{capabilities provided by primitive } p \\[2pt]
T_t &\subseteq U
   && \text{capabilities observed for structural type } t \\[2pt]
U(S) &:= \bigcup_{p \in S} A_p \quad (S \subseteq P)
   && \text{capability union of a set of primitives}
\end{aligned}
$$

**Definition 4.1 (cover).** A set $S \subseteq P$ *covers* a target $T \subseteq U$ iff
$U(S) \supseteq T$. The family of covers of $T$ is
$$
\mathrm{Cov}(T) \;:=\; \{\, S \subseteq P \;\mid\; U(S) \supseteq T \,\}.
$$

**Definition 4.2 (over-coverage).** For a cover $S \in \mathrm{Cov}(T)$,

$$
\mathrm{oc}(T, S) \;:=\; \lvert U(S) \setminus T \rvert
$$

— the number of behaviours the rounded type admits that were never observed.

**Definition 4.3 (rounded type).** The rounded type of $T$ is the lexicographic minimiser

$$
\mathrm{round}(T) \;:=\; \arg\min_{S \in \mathrm{Cov}(T)} \bigl(\, \mathrm{oc}(T, S),\; \lvert S \rvert \,\bigr)
$$

— the *tightest* cover first, and among equally tight covers the *smallest* one. Remaining ties are
broken by the lexicographically smallest sorted tuple of primitive indices, so the minimiser is
unique. By Lemma 4.6.1 this equals the minimiser of $(\lvert U(S) \rvert, \lvert S \rvert)$ —
$(W(U(S)), \lvert S \rvert)$ under the weights of §4.6a, which are part of the objective and not a
refinement of it. The alternative **count objective** swaps the two components,
$(\lvert S \rvert, \mathrm{oc}(T,S))$: minimum cardinality first (§4.6).

Control flow:

```
for each structural type t:
    T      = capability_bitset(t)                      # R1
    if T is empty: emit {}                              # no primitive needed
    P      = all allowed primitives                     # R2  (25; the reduction is only valid
                                                       #   for the count objective, §4.3)
    S      = round_w(T)                                 # R3b/R6  (exact search, no table)
    emit   S (+ padding entries for sizes no primitive supports)    # R7
```

with a per-mask memo table in front (R5) and the whole thing over flat bitsets (R1). The search is
§4.4b; §4.4a describes the equivalent precomputed-table formulation, which is 2–30× slower and
needs a table that must be capped (§4.5), but is a useful independent oracle. The per-capability
weights are *not* optional — the default table is in §4.6a.

*Rendering.* The formulas in this section are plain GitHub-flavoured Markdown math (`$…$` inline,
`$$…$$` display) and use only constructs supported by both GitHub (KaTeX) and Typora (MathJax v3):
every inline span stays on one line, and line breaks occur only inside `aligned` environments. In
Typora, enable **Inline Math** under *Preferences → Markdown*.

### 4.2 R1 — Flat bitset capability model

Replace `CapabilityVec`'s `std::map<key, count>` with:

* a **global key table** (key → bit index) built once from the primitive set: $m = 292$ keys →
  $\lceil m/64 \rceil = 5$ words;
* per-primitive **mask** ($5$ words) and per-type **target mask** ($5$ words);
* per-key **multiplicity counts** only where the multi-set semantics actually matter (§1.2): a
  `uint8` array of length $m = 292$, used by the elimination control, not by the exact solver.

Cost per type drops from $O(\lvert P \rvert \cdot m \log m)$ map-node operations ($\approx 10^4$)
to $O(\lvert T \rvert + \lvert P \rvert)$ word operations. Measured ≈ 1.4 ms → 29.3 µs per type
for the *same* algorithm (§5.2).

### 4.3 R2 — Dominance reduction (kernelisation)

**Proposition 4.3 (dominance).** Let $p, q \in P$ with $A_q \supseteq A_p$, and let
$S \in \mathrm{Cov}(T)$ with $p \in S$. Then $S' := (S \setminus \{p\}) \cup \{q\}$ is again in
$\mathrm{Cov}(T)$, and

$$
\lvert S' \rvert = \lvert S \rvert,
\qquad
U(S') = U(S) \cup (A_q \setminus A_p),
\qquad
\lvert U(S') \rvert = \lvert U(S) \rvert + \lvert (A_q \setminus A_p) \setminus U(S) \rvert \;\ge\; \lvert U(S) \rvert .
$$

*Proof.* $A_p \subseteq A_q$ gives $U(S') \supseteq U(S) \supseteq T$, so $S' \in \mathrm{Cov}(T)$,
and $\lvert S' \rvert = \lvert S \rvert$ because one primitive is swapped for another. For the
union, with $R := S \setminus \{p\}$ we have $U(S) = \bigcup_{r \in R} A_r \cup A_p$ and
$U(S') = \bigcup_{r \in R} A_r \cup A_q$, hence $U(S') = U(S) \cup (A_q \setminus A_p)$, which gives
the cardinality identity. ∎

**Consequence.** $p$ is never needed in a minimum-cardinality cover: by Proposition 4.3, $q$ can
replace it at the same cost. But the replacement can only *enlarge* the union, so the rule is
value-preserving for the count objective (§4.6) and invalid for the precision objective. Apply
the rule to the primitive set once, at start-up.

On this repository's default primitive set this removes **7 of 25** primitives. **[corrected
2026-11-13]** The dropped set is exactly

```
Char, UChar, Undefined, Undefined1, Undefined2, Undefined4, Undefined8
```

The dominance chains are broader than "the `Undefined*` family is dominated by the sized integer
primitives": `Char` and `UChar` are themselves dominated by `ShortShort` and `UShortShort`
respectively (the `short short` rows carry the byte-size operations *plus* the wider ones), and
`Undefined1` is dominated by `Bool`, `Char` and `UChar` in addition to those. Conversely
`Undefined2/4/8` are dominated by `Short`/`UShort`, `Float`/`Int`/`Uint` and
`Double`/`Long`/`ULong`. Dumping the incidence matrix is how this was verified. The reduction is
exactly the "dominated set" rule from Nemhauser, Trotter & Wolsey (1974), and it shrinks the
precomputed tables by ~3× ($\binom{25}{4} = 12\,650 \;\to\; \binom{18}{4} = 3\,060$ candidates).

**Scope of the rule.** The reduction preserves the *minimum count* — measured: 1.959 primitives
per type with and without it (§5.2) — but it does **not** preserve the *tightest* cover, because
replacing $p$ by $q$ adds $A_q \setminus A_p$ to the union (Proposition 4.3). It is therefore
valid for the count objective (§4.6) and invalid for the precision objective, which must be
solved over the full 25-primitive set: over the reduced set the over-coverage of the optimum is
20.09, over the full set 16.23 (§5.2). The reduction's benefit is table size only, and it is a
*loss* whenever the secondary objective is precision.

**[corrected 2026-11-13]** It also changes the output for 1-byte integer primitives: `Char` and
`UChar` are *not in* the reduced set, so the count objective over it can never emit them.
Measured: over the reduced set only 18 of the 25 primitives round to themselves, against 25 of 25
over the full set (§5.4). The upstream-analogous "primitives round to themselves" test (§4.10
step 4) therefore fails on the reduced set for exactly the seven dropped primitives.

### 4.4 R3 — The core: exact search

Two exact searches over the same model are given. **4.4b is the recommendation**; 4.4a is the
original recommendation of this note, retained because it is a good independent oracle and
because its candidate order encodes the objective directly.

#### 4.4a R3a — Precomputed subset unions + a bit-parallel cover index

**Key observation:** the primitive set is *fixed for the whole binary*. The expensive part of set
cover — enumerating and evaluating candidate sets — can therefore be done **once**, not per type.

For each size $k$ (levels are built lazily, §4.5):

1. Enumerate all $\binom{n}{k}$ subsets of the primitive set; store the union mask $U(S)$ of each,
   sorted by $\lvert U(S) \rvert$ ascending.
2. Build, for every capability key $f \in U$, a bitmap over the candidates that cover $f$:
   $\mathrm{cover}[f]$ = bitset of candidate indices $i$ with $f \in U(S_i)$.

A query for target $T$ is then:

```
for k = 1 .. K_max:
    acc = AND over f in T of cover[f]        # word-parallel, |T| ANDs of ceil(binom(n,k)/64) words
    if acc != 0: return the first candidate in acc   # the minimum cover size is k
```

In formulas, the level-$k$ candidate set is
$\mathcal{C}_k = \{\, S \subseteq P \mid \lvert S \rvert = k \,\}$ and the bitmap of a capability
is the set of candidates that contain it:

$$
\mathrm{cover}[f] \;=\; \bigl\{\, i \in \mathcal{C}_k \;\bigm|\; f \in U(S_i) \,\bigr\},
\qquad
\mathrm{acc}(T) \;=\; \bigcap_{f \in T} \mathrm{cover}[f].
$$

The first $k$ with a non-empty intersection is the **minimum** cover size, and the first set bit
is a minimum cover (candidates are stored sorted by union size, so the first hit is also the
tightest among that size). The precision objective uses the same tables with a different scan
(§4.6): it looks at *every* level and keeps the cover with the smallest union.

Cost per query: $\lvert T \rvert \cdot \left\lceil \binom{n}{k}/64 \right\rceil$ word operations —
for $n = 18$, $k = 4$, $\lvert T \rvert \approx 30$: ≈ 1 500 word operations, i.e. **2.0 µs per
type** measured, with a 162.5 KiB table.

$K_{\max} = 4$ covers every instance in the measurements: with $K_{\max} = 4$ all 20 032 samples
had a cover of size $\le 4$ (0 truncated), while the greedy needed 5 primitives for 126 of them —
those are among the 1 250 cases where the greedy is above the optimum. $K_{\max} = 6$ is still
cheap ($\binom{18}{6} = 18\,564$ candidates, ≈ 0.7 MiB of bitmaps). For the precision objective the
primitive set is the full one, so the corresponding figures are $\binom{25}{4} = 12\,650$
candidates (≈ 0.5 MiB of bitmaps) and $\binom{25}{6} = 177\,100$ (≈ 8.9 MiB).

#### 4.4b R3b — Depth-first branch and bound over capabilities (recommended)

**[new 2026-11-13]** The instance is tiny on the *element* side as well: the mean number of
primitives that provide a given capability is **1.73** (max 22, on `copy_size = 8`), so a
depth-first search that branches on the most constrained uncovered capability is almost
deterministic.

The method is the standard depth-first branch-and-bound for covering problems — primal
incumbent plus dual bound [18, 19] — whose branching mode "cover a fixed element" is that of
Algorithm X [34]; the element is chosen most-constrained-first as in [35, §3.2], and the
forced-set and set-redundancy reductions are the propagation rules of [21] and [19] (also
[35, Props. 5–6]). The bound is the optimistic completion bound of [35, Prop. 7] lifted to
element weights by Lemma 4.6.1. Nothing below is algorithmically new; the contribution is the
instantiation (bitset capability model, weighted objective, and the measurement that this
incidence matrix is almost a function) and the proof that the instantiation is exact.

**State and elementary operations.** For $e \in U$ let
$$
C_e \;:=\; \{\, p \in P \;\mid\; e \in A_p \,\}
$$

be the *coverers* of $e$. A *state* is a pair $\sigma = (S, X)$ with $S \subseteq P$ and
$X = T \setminus U(S)$; $S$ is the selected set and $X$ the uncovered target. The *cost* of a
state is $\kappa(\sigma) := W(U(S))$, and the lexicographic key of a set $R \subseteq P$ is
$$
\lambda(R) \;:=\; \bigl(\, W(U(R)),\; \lvert R \rvert,\; \iota(R) \,\bigr),
$$

where $\iota(R)$ is the sorted index tuple of $R$. The following observation is used
throughout:

*Lemma 4.4b.1 (uncovered coverers are unselected).* If $e \in X$ then $C_e \cap S = \emptyset$.

*Proof.* $e \in X = T \setminus U(S)$ gives $e \notin U(S) = \bigcup_{p \in S} A_p$, so no
$p \in S$ has $e \in A_p$. ∎

*Definition 4.4b.2 (transition).* For $q \in P$,
$\sigma \oplus q := (S \cup \{q\},\; T \setminus (U(S) \cup A_q))$; its uncovered set is
$X \setminus A_q$ by definition.

*Definition 4.4b.3 (extensions).*
$\mathrm{Ext}(\sigma) := \{\, R \subseteq P \;\mid\; S \subseteq R \;\wedge\; U(R) \supseteq T \,\}$.

Consequently, by Lemma 4.4b.1, an uncovered $e$ is *forced* exactly when
$\lvert C_e \rvert = 1$ and *dead* exactly when $\lvert C_e \rvert = 0$.

**Forced closure.** Let $\Phi$ be the operator that applies the forced rule exhaustively:
$$
\Phi(S, X) := \bigl(\, S^\ast,\; T \setminus U(S^\ast) \,\bigr),
\qquad
S^\ast := \textstyle\bigcup_{i \ge 0} F^i(S),
$$

where $F(S) := S \cup \{q\}$ if some $e \in X$ has $C_e \setminus S = \{q\}$, and $F(S) := S$
otherwise.

*Lemma 4.4b.4 (commutation of forced moves).* Let $e \ne e'$ be forced, with
$C_e \setminus S = \{q\}$ and $C_{e'} \setminus S = \{q'\}$. Then either $q = q'$, or $e'$ is
still forced in $\sigma \oplus q$ with the same coverer:
$C_{e'} \setminus (S \cup \{q\}) = \{q'\}$.

*Proof.* Assume $q \ne q'$. If $q \in C_{e'}$ then $q \in C_{e'} \setminus S = \{q'\}$, so
$q = q'$; hence $q \notin C_{e'}$ and $q$ does not cover $e'$. Therefore
$C_{e'} \setminus (S \cup \{q\}) = C_{e'} \setminus S = \{q'\}$. ∎

*Corollary 4.4b.5 (confluence).* Applying forced moves in any order yields the same set $S^\ast$;
in particular $\Phi$ is well defined.

*Proof.* Let $m$ be the number of distinct coverers of forced elements. Each forced element has a
unique coverer, and by Lemma 4.4b.4 applying one of these $m$ moves either is one of them (and
covers every element it forces) or leaves every other forced element forced with the same
coverer. Hence all $m$ moves are applicable in any order and all are applied, with the same union.
Newly forced elements depend only on the resulting set, so induction on $m$ gives a unique fixed
point. ∎

*Lemma 4.4b.6 (closure preserves optima).* If $R \in \mathrm{Ext}(\sigma)$ and $S^\ast$ is
as in $\Phi(\sigma)$, then $R \in \mathrm{Ext}(\Phi(\sigma))$.

*Proof.* $S \subseteq S^\ast$, so $S^\ast \subseteq R$ by $S \subseteq R$; and
$U(R) \supseteq T$. ∎

**Redundancy burn.** For $R \subseteq P$, let $\beta(R)$ be any fixed point of deleting
$q \in R$ with $U(R \setminus \{q\}) = U(R)$.

*Lemma 4.4b.7.* $\beta(R) \subseteq R$, $U(\beta(R)) = U(R)$, and $\lvert \beta(R) \rvert$ is
minimal among the subsets of $R$ with the same union.

*Proof.* Each deletion leaves the union unchanged and strictly shrinks the set, so a fixed point
is reachable. Let $T' \subseteq \beta(R)$ with $U(T') = U(\beta(R))$. If $q \in \beta(R) \setminus T'$
then $U(\beta(R) \setminus \{q\}) \supseteq U(T') = U(\beta(R))$, so $q$ would be deletable — hence
$T' = \beta(R)$. ∎

**Lower bound.**

*Lemma 4.4b.8 (admissible bound).* For every $R \in \mathrm{Ext}(\sigma)$,
$\mathrm{LB}(\sigma) \le W(U(R))$ with $\mathrm{LB}(\sigma) := W(U(S)) + W(X)$.

*Proof.* $X \subseteq T \subseteq U(R)$, and $X \cap U(S) = \emptyset$; hence
$U(S) \cup X \subseteq U(R)$ as a disjoint union, and $W$ is additive on disjoint sets. ∎

**Branching.** Let $e(\sigma) \in \arg\min_{e \in X} \lvert C_e \rvert$, ties broken by
increasing bit index.

*Lemma 4.4b.9 (complete branching).* If $X \ne \emptyset$ then every $R \in \mathrm{Ext}(\sigma)$
contains some $q \in C_{e(\sigma)}$, and
$\mathrm{Ext}(\sigma \oplus q) = \{\, R \in \mathrm{Ext}(\sigma) \;\mid\; q \in R \,\}$.

*Proof.* $e(\sigma) \in X \subseteq T \subseteq U(R)$, so some $q \in R$ covers $e(\sigma)$,
i.e. $q \in C_{e(\sigma)}$. The extension identity is immediate from Definition 4.4b.3 and
$S \cup \{q\} \subseteq R \iff S \subseteq R \wedge q \in R$. ∎

**The procedure.** With a global incumbent `best`, initialised to a feasible cover (a greedy, then burned; the
initialisation only affects pruning, not Theorem 4.4b.12):
$$
\begin{aligned}
&\textbf{search}(\sigma): \\
&\quad \sigma \leftarrow \Phi(\sigma) \\
&\quad \textbf{if } X = \emptyset \textbf{ then } \mathrm{record}(\sigma);\ \textbf{return} \\
&\quad \textbf{if } \exists e \in X : \lvert C_e \rvert = 0 \textbf{ then return} \\
&\quad \textbf{if } \mathrm{LB}(\sigma) > \kappa(\mathrm{best}) \textbf{ then return} \\
&\quad e \leftarrow \arg\min_{e \in X} \lvert C_e \rvert \\
&\quad \textbf{for } q \in C_e \textbf{ do } \mathrm{search}(\sigma \oplus q) \\[2pt]
&\textbf{round}_w(T) := \textbf{if } T = \emptyset \textbf{ then } \emptyset
  \textbf{ else } (\mathrm{search}((\emptyset, T));\ \mathrm{best}),
\end{aligned}
$$

where $\mathrm{record}(\sigma)$ performs $S \leftarrow \beta(S)$ and
$\mathrm{best} \leftarrow S$ if $\lambda(S) <_{\mathrm{lex}} \lambda(\mathrm{best})$.

**Termination.**

*Lemma 4.4b.10 (termination).* Every recursion terminates; the depth is at most $\lvert P \rvert$.

*Proof.* Each transition adds $q \notin S$ (Lemma 4.4b.1), so $S$ strictly grows and
$\lvert S \rvert \le \lvert P \rvert$; each node has at most $\lvert P \rvert$ children. ∎

*Remark 4.4b.11 (no dead ends).* If every capability of $T$ is covered by some primitive, an
internal node never dies: $\lvert C_e \rvert \ge 1$ for $e \in X$ by assumption. Uncoverable
targets are handled once, by the padding virtual sets of §4.7, which are ordinary members of $P$
here.

**Correctness.**

*Theorem 4.4b.12 (exactness).* If $T$ has a cover, $\textbf{round}_w(T)$ is a lexicographic
minimiser of $\lambda$ over $\mathrm{Cov}(T)$.

*Proof.* For $T = \emptyset$ the answer $\emptyset$ is trivially the minimiser. Otherwise let
$S^\star$ be a minimiser, which exists because $P$ is finite and $\mathrm{Cov}(T)$ is non-empty. Maintain the invariant: the current node $\sigma$ satisfies
$S^\star \in \mathrm{Ext}(\sigma)$. It holds at the root $(\emptyset, T)$. Let $\sigma$ satisfy it
and let $\sigma' = \Phi(\sigma)$.

*Leaf.* If $X = \emptyset$ after closure, then $S \subseteq S^\star$ and $U(S) \supseteq T$. If
$S \subsetneq S^\star$, some $p \in S^\star \setminus S$ exists, and $S^\star \setminus \{p\}$
covers $T$ because $S$ does; by $U(S^\star \setminus \{p\}) \subseteq U(S^\star)$ its key is
lexicographically smaller — contradicting minimality. Hence $S = S^\star$ and
$\mathrm{record}$ keeps `best` at a key no worse than $\lambda(S^\star)$.

*Internal node.* By Lemma 4.4b.6, $S^\star \in \mathrm{Ext}(\sigma')$. Since $X \ne \emptyset$ and
$S^\star$ covers $T$, Lemma 4.4b.9 gives some $q \in S^\star \cap C_{e(\sigma')}$. The child
$\sigma' \oplus q$ satisfies the invariant and is not pruned: by Lemma 4.4b.8,
$\mathrm{LB}(\sigma' \oplus q) \le W(U(S^\star)) \le \kappa(\mathrm{best})$ because `best` is a
feasible cover. The induction therefore reaches a leaf through unpruned nodes, and that leaf
records $S^\star$. Pruning uses a strict inequality, so equal-cost subtrees are
still explored and the count and index tie-breaks are decided exactly. ∎

**Cost.** A node costs $O\bigl(\lvert T \rvert + \sum_{e \in T} \lvert C_e \rvert\bigr)$
word operations for closure and branching, and the recursion stack is
$O(\lvert P \rvert \cdot \lceil m/64 \rceil)$ words. The measured search has mean 2.85 and
maximum 88 nodes per corpus type (287 over the fuzz corpus), because
$\mathbb{E}\,\lvert C_e \rvert = 1.73$.

The padding virtual sets of §4.7 need no special case — they are simply more sets in $P$.

**Why it beats §4.4a.** Measured on the same machine, corpus and objective (§5.4):

| | §4.4a tables | §4.4b search |
|---|---|---|
| corpus, unweighted (same objective) | 10.25 µs/type | **4.43 µs/type** |
| corpus, weighted (§4.6a) | exact, 0/200 mismatches, not timed | **3.5–4.9 µs/type across runs** |
| random targets (140 000, 7 densities) | 133 µs/type, **118 219 misses at $K_{\max}=6$** | **10.1 µs/type, 0 misses** |
| full-universe target | miss at $K_{\max}=4$ | **1 node, 41.8 µs** |
| memory | 0.5 MiB (@4) / 8.5 MiB (@6) / >3 GiB (@18) | 25 × 5 words |
| cap | $K_{\max}$ (§4.5) | none |
| nodes per type | n/a | mean 2.85 / max 74 (unweighted corpus), max 88 (weighted corpus), max 287 (140 000-target fuzz) |

Exactness was cross-checked against §4.4a: 0 mismatches on all 20 032 corpus samples and on the
21 781 random targets where the capped table still had a cover. Worst-case search size over
140 000 random targets was 287 nodes with a 1 000 000-node cap never    hit.

**R5 — the per-mask memo table.** Both searches are a pure function of the target mask, so a
hash map from mask to answer in front of the solver turns a repeated type into a hash lookup:
0.15–0.27 µs per type measured (§5.2). In the synthetic corpus only 18 223 of 20 032 masks are
distinct, so the win there is small, but real binaries contain many variables with identical
observed behaviour, and TRex re-runs the rounding over the whole type container in one call
(§2, W5).

### 4.5 R4 — Level growth and the $K_{\max}$ cap (applies to §4.4a only)

§4.4b has no levels and therefore no cap; this section describes what §4.4a must do instead.

There is no branch-and-bound fallback. The only way a query can fail is that the search space
was truncated at a fixed $K_{\max}$; so instead of a cap *plus* a fallback, the solver **builds
the levels lazily**, $k = 1, 2, 3, \dots$, and stops as soon as the answer is known.

*Count objective.* The scan stops at the first level that contains a cover, so it needs exactly
the levels up to the minimum cover size. The union of all allowed primitives covers every target
that any primitive can cover, so a cover of size $\le \lvert P \rvert$ always exists and the level
enumeration terminates: the count objective is **exact, with no fallback and no cap**. Levels
beyond the last needed one are never built.

*Precision objective.* The best cover can be at a *larger* level than the minimum-count one
(§4.6: 30 of 20 000 samples), so this objective scans every level that exists. The scan is
exact over the built levels; the number of levels is a configuration ($K_{\max}$, default 4).
Two measurements bound the risk: at $K_{\max} = 6$ the results are **identical** to
$K_{\max} = 4$ on all 20 032 samples, and the real corpus needs one primitive per type — so the
cap is not binding on anything measured. The scan also has an exact early exit (a level's minimum
union cost is non-decreasing in $k$ — Lemma 4.6.5 — so a level whose minimum is not better than
the incumbent ends the scan), but that exit rarely fires: the cheapest subsets of the primitive
set are the capability-poor ones (`Code` costs 1 capability, `Code`+`Bool` costs 2), so the level
minimum is a weak bound against a typical incumbent of 50–100 capabilities. It is kept because it
is free, not because it helps.

**[corrected 2026-11-13] The cap *is* binding, and the "no cap" escape is only nominal.** The
statement above is true of the corpus, and false in general. A target that is the whole universe —
a variable observed to do everything the primitive set can do, which is a legal structural type —
has minimum cover size **18**, so at $K_{\max} = 4$ and even at $K_{\max}=6$ both objectives report
"no cover found" (§5.4). Building the levels lazily to $k = 18$ does terminate, but the cumulative
candidate count is $\sum_{k\le18}\binom{25}{k} = 33\,308\,925$ — about **3 GiB** with the
prototype's per-candidate representation, plus 1.16 GiB of cover bitmaps. The growth is:

| levels built | candidates | cover bitmaps | candidate records |
|---|---|---|---|
| $k \le 4$ | 15 275 | 0.5 MiB | < 1 MiB |
| $k \le 6$ | 245 505 | 8.5 MiB | 15 MiB |
| $k \le 8$ | 1 807 780 | 63 MiB | 110 MiB |
| $k \le 12$ | 16 777 215 | 570 MiB | 1.0 GiB |
| $k \le 18$ | 33 308 925 | 1.13 GiB | 1.99 GiB |

The level tables are therefore a *cache of a bounded region* of the search space, not an
uncapped exact method in practice; §4.4b gives the same answers with none of this.

*Cost.* Level $k$ costs $\binom{\lvert P \rvert}{k}$ candidates and
$\left\lceil \binom{\lvert P \rvert}{k}/64 \right\rceil$ words per capability bitmap. The
precision query costs
$\lvert T \rvert \cdot \sum_k \left\lceil \binom{\lvert P \rvert}{k}/64 \right\rceil$ word operations —
21.2 µs per type measured at $K_{\max} = 4$, 233 µs at $K_{\max} = 6$ (§5.2), against 1 427 µs for
the current implementation. Measured against §4.4b on random targets the capped table is 5–33×
slower (worst at high target density) *and* misses 84 % of them at $K_{\max}=6$ (§5.4).

*What is given up.* The LP-dual / Lagrangian bounds of the set-cover literature (§3.2) are not
needed for the C primitive set: with a mean coverer degree of 1.73, propagation answers most
instances outright (§4.4b). They become relevant only if the primitive set grows to the point
where propagation stops firing (aggregates, user-defined types); then the right move is a solver
(SCIP) for the *whole type container*, not per-variable branching over millions of tiny
instances.

### 4.6 R6 — The objective: precision (minimum over-coverage)

**The measure.** With the definitions of §4.1, the quantity to minimise is the over-coverage of a
cover (Definition 4.2): $\mathrm{oc}(T,S) = \lvert U(S) \setminus T\rvert$ for
$S \in \mathrm{Cov}(T)$. $U(S)$ is the behavioural content of the rounded type, and exactly what
`apply_to_structural_type` writes back into the structural type. The cover condition
$U(S) \supseteq T$ is precisely the containment test of `CapabilityVec::is_smaller_type_than`,
because every target capability has count 1 and every primitive provides each of its capabilities
exactly once (§7: the multi-set semantics and the set semantics agree on the target).

**Lemma 4.6.1 (union identity).** If $S$ covers $T$, then
$\mathrm{oc}(T,S) = \lvert U(S)\rvert - \lvert T\rvert$; with weights,
$\mathrm{oc}_w(T,S) = W(U(S)) - W(T)$.
*Proof.* $U(S) = T \sqcup (U(S) \setminus T)$ with the two parts disjoint, so
$\lvert U(S)\rvert = \lvert T\rvert + \lvert U(S) \setminus T\rvert$; the weighted form sums the
same identity over $f \in U(S) \setminus T$. ∎

**Lemma 4.6.2 (monotonicity).** If $S \subseteq S'$ then $U(S) \subseteq U(S')$.
*Proof.* $U(S) = \bigcup_{p \in S} A_p \subseteq \bigcup_{p \in S'} A_p = U(S')$. ∎

**Corollary 4.6.3 (minimality).** A lexicographic optimum $S^\star \in \mathrm{Cov}(T)$ is
inclusion-minimal: for every $p \in S^\star$, the set $S^\star \setminus \{p\}$ does not cover $T$.
*Proof.* If it were still a cover of $T$, it would use one primitive less and provide a union no
larger (Lemma 4.6.2), so its pair $(\mathrm{oc}(T,\cdot), \lvert \cdot\rvert)$ would be
lexicographically smaller — contradicting optimality. ∎

**The objective.** Among all covers of $T$, choose the one that admits the fewest behaviours that
were never observed:

$$
\begin{aligned}
\min_{S \in \mathrm{Cov}(T)}\quad & \mathrm{oc}(T, S) \;=\; \lvert U(S) \setminus T \rvert \\[2pt]
\text{subject to}\quad & U(S) \supseteq T
\end{aligned}
$$

with the tie-break: fewer primitives $\lvert S \rvert$, then the lexicographically smallest sorted
tuple of indices.

**Lemma 4.6.4 (the objective is computable).** By Lemma 4.6.1, minimising $\mathrm{oc}(T,S)$ over
$\mathrm{Cov}(T)$ is the same as minimising $\lvert U(S)\rvert$ — a property of the cover alone,
independent of the target. Three consequences:

1. **The tables do not change.** The union mask of every candidate subset, and its size, are
   precomputed once (§4.4). The objective only decides the order of the candidates inside a
   level and which level's optimum wins; no per-target work is added beyond the AND pass.
2. **Weights are free.** With a per-capability weight $w : U \to \mathbb{R}_{\ge 0}$ and
   $W(X) := \sum_{f \in X} w(f)$, Lemma 4.6.1 generalises verbatim:
   $\mathrm{oc}_w(T, S) = W(U(S)) - W(T)$ for every cover $S$ of $T$. The OSPREY-style weighted
   objective (bibliography item 4) is therefore *the same algorithm* with a different sort key —
   the precomputed tables are unchanged. The weights are also the only place where "which
   over-covered behaviour is worse" can be expressed (a spurious `is_pointer` is far worse than a
   spurious copy size).
3. **The objective is monotone.** By Lemma 4.6.2,
   $S \subseteq S' \Rightarrow U(S) \subseteq U(S')$, so the optimum is attained at an
   inclusion-minimal cover (Corollary 4.6.3), and the tie-break picks the cheapest such cover: no
   cover with a behaviourally redundant primitive can be optimal.

### 4.6a R6a — The default weight table (required, not optional)

**[new 2026-11-13]** Consequence 2 above undersells the weights: with $w \equiv 1$ the objective
*breaks the phase's own output contract*. `CapabilityVec::apply_to_structural_type` throws
`InvariantError("Pointerness failure.")` when the rounded union carries `is_pointer` but the
structural type has no `pointer_to` — and only the canonical `VoidPtr` primitive provides
`is_pointer`, so *any* cover that contains `VoidPtr` adds it. `VoidPtr` is the cheapest cover for a
large class of 8-byte targets — 16 capabilities, which is the pointer flag plus the copy size 8,
the upper bound 8 and twelve of the common 8-byte integer operations — so with unit weights both
exact objectives pick it for plain integer targets:

| objective (full primitive set, synthetic corpus) | pointer on a non-pointer target |
|---|---|
| upstream greedy | **0** |
| exact minimum count | 1857 / 20 032 (9.3 %) |
| exact minimum over-coverage, unit weights | 1887 / 20 032 (9.4 %) |
| exact minimum over-coverage, weights of this section | **0** |

The greedy is accidentally safe: `compare_expensiveness_to` lists `cap_is_pointer` **first**, and
the elimination loop walks the order backwards, so the pointer capability is the first thing the
greedy tries to delete. Replacing the greedy with a *correct* optimiser of a *wrong* objective
would therefore crash ~9 % of types. `is_code` does not leak for the same reason — `Code` covers
nothing else, so it is only selected when the target has it — but whole capability *classes* do:
with unit weights the minimum-count objective picks a float primitive for a target with no float
operation in 1431 / 20 032 cases (7.1 %), against 0 for the greedy. A `float` for a copied integer
is not an invariant break, but it is a worse type.

Default table, implemented as weights on *over-covered* capabilities (`prefer_signed_integers_when_rounding`
is the existing config flag):

| capability class | $w(f)$ | why |
|---|---|---|
| `is_pointer` | $10^6$ | hard input to `apply_to_structural_type` |
| `is_code` | $10^4$ | strong claim about the variable |
| float op | $100$ | wrong category is a visible mis-inference |
| `zero_comparable`, `observed_boolean` | $10$ | weak behavioural claims |
| unsigned integer op, when the signed preference is on | $2$ | preserves `prefer_signed_integers_when_rounding` |
| everything else (signed int ops, boolean ops, sizes) | $1$ | |

Measured with this table: pointer leaks 0, float leaks 0, mean over-coverage 17.60 and mean 2.020
primitives per type — better than the greedy on both axes (17.65 / 2.022) and 150–210× faster
(3.5–4.9 µs vs 733–1427 µs per type, §5.4). On the real corpus the weights cost nothing: the weighted
answer equals the unweighted one (5.72 over-covered capabilities, 1.000 primitives per type).

Ordering the objective lexicographically with `is_pointer` as the first component is equivalent
to $w(\texttt{is\_pointer}) = \infty$ and is a defensible alternative if the weight interactions
ever become surprising; the search of §4.4b supports both, and its bound is valid for any
$w \ge 0$.

**Why the dominance reduction must not be used with this objective.** §4.3 drops a primitive $p$
when some $q$ covers a superset of $p$'s capabilities. By Proposition 4.3 that preserves
minimum-*cardinality* covers — $q$ can replace $p$ at the same cost — but it does **not** preserve
the *tightest* cover: replacing $p$ by $q$ adds $A_q \setminus A_p$ to the union, so the dominated
primitive is often the tighter one. The reduction is therefore valid for the count objective only,
and the precision objective must be solved over all 25 primitives
($\binom{25}{4} = 12\,650$ candidates instead of $\binom{18}{4} = 3\,060$). Measured on the
synthetic corpus: solving the **count** objective over the full primitive set gives a mean
over-coverage of **16.23**, and over the dominance-reduced set **20.09** — the reduction, not the
objective, is what costs precision. (The minimum *count* is 1.959 primitives either way, so the
reduction buys nothing there beyond table size.)

**The query.** For each level $k$ (cover size) the candidates are sorted by $W(U(S))$ ascending —
with $w \equiv 1$ this is $\lvert U(S) \rvert$ — and the per-level minimum of the scan below is
taken over $W$. (The first set bit is then the level's optimum only because the level is sorted;
the §4.4b search does not need the sort.) For a target $T$:

```
best = ⊥
for k = 1, 2, 3, ...:                  # levels in increasing size
    acc = AND over f in T of cover[f]   # candidates of this level that cover T
    if acc is empty: continue
    c = first set bit of acc            # this level's smallest weighted union among its covers
    if best is ⊥ or W(U(c)) < W(U(best)): best = c
```

The first set bit is that level's optimum, because the level is sorted by weighted union size.
The scan stops early, by the following lemma.

**Lemma 4.6.5 (level monotonicity).** Let
$\mathcal{C}_k := \{\, S \subseteq P \mid \lvert S \rvert = k \,\}$ be the level-$k$ candidates
(§4.4) and $c_k := \min_{S \in \mathcal{C}_k} W(U(S))$ their cheapest union. Then
$c_k \le c_{k+1}$.
*Proof.* Let $S' \in \mathcal{C}_{k+1}$, pick $p \in S'$ and put
$S'' := S' \setminus \{p\} \in \mathcal{C}_k$. By Lemma 4.6.2, $U(S'') \subseteq U(S')$, so
$W(U(S'')) \le W(U(S'))$ for any $w \ge 0$; minimising over $S''$ and then over $S'$ gives
$c_k \le c_{k+1}$. ∎

So once a level's minimum is not better than the incumbent, no later level can improve on it. The
prototype runs the pruned scan, the unpruned scan and a brute-force scan over every precomputed
candidate on a verification pass (200 samples): 0 mismatches. (The early exit is *correct* but
rarely fires — the cheapest subsets are the capability-poor ones, so a level's minimum is a weak
bound against a typical incumbent of 50–100 capabilities; see §4.5.)

**[corrected 2026-11-13] What the choice of objective is worth — in the right currency.** The
paragraph above measures the objective with $w \equiv 1$ and concludes it is worth 0.02
capabilities. That is true of the *count* of over-covered capabilities and false of their
*category*: the same comparison hides the 9.4 % pointer leaks and 7.1 % float leaks of §4.6a that
the greedy does not have. **Those leaks belong to the unit weight table, not to the choice
between the two objectives** — both objectives leak, and both stop leaking under §4.6a's weights.
What remains between the objectives once the weights are fixed is 0.02 capabilities, exactly as
measured. So the ordering of the three decisions is: search exactly, weight the classes, and only
then pick between count and precision.

**Recommendation.** Implement the weighted precision objective as the default — the paper's §5.1
rationale ("the most precise primitive available that is consistent with the only observed
operation") plus the default weight table of §4.6a, which is what makes the output satisfy the
phase's own contract. Keep the count objective and the upstream greedy behind the configuration
flag (§4.10) for the differential gate, and keep the weights as the knob for expressing which
over-covered behaviour is worse.

### 4.7 R7 — Padding as first-class virtual sets

Model "cover this copy size with $N$ padding bytes" as a **virtual primitive** whose capability
set is $\{\, \texttt{copy\_size} = N \,\}$. Then the optimizer can trade padding against a real
primitive instead of having padding forced on it before the search starts. Note that padding is
currently emitted for sizes *no* primitive supports, so in practice this changes little — but it
removes a special case from the search loop and makes the objective well-defined.

With the objective of §4.6 the padding case needs no extra rule: the virtual primitive's
capability ($\texttt{copy\_size} = N$) is *in* the target, so it contributes nothing to the
over-coverage ($\lvert U(S) \rvert - \lvert T \rvert$ is unchanged by adding it) and it is always
preferred over a real primitive that would add over-covered capabilities. The virtual set is
therefore free in the objective and the optimizer picks it exactly when it is the cheaper way to
cover that size.

### 4.8 R8 — Optional: local-search refinement

If the exact solver is ever replaced by a cheaper heuristic (e.g. on a very large primitive set),
a non-oblivious local search (Levin & Yovel 2009) or a Lagrangian bound + repair
(Caprara, Fischetti & Toth 1999) can improve the greedy at low cost. With R3 in place this is
not needed for the C primitive set; it is listed for completeness because it is the only
*asymptotically* better approximation route (§3.1).

### 4.9 Cost model

| Step | Cost | Notes |
|---|---|---|
| Build key table + primitive masks | $O(\lvert P \rvert \cdot m)$ once | $\lvert P \rvert = 25$, $m = 292$ |
| Dominance reduction | $O(\lvert P \rvert^2 \cdot m/64)$ once | 7 primitives dropped; **count objective only** (§4.3) |
| **Search (§4.4b)** | $O(\text{nodes} \cdot (\lvert T \rvert + \Sigma_{f \in T} d(f)))$ per type | mean 2.85 nodes, max 88 (corpus), 287 (fuzz); $d$ = coverer degree, mean 1.73 |
| Search, memoised (R5) | $O(1)$ per type (hash lookup) | identical answer, no re-search |
| Tables (§4.4a), $k \le 4$ | $O\left(\sum_k \binom{n}{k} \cdot m\right)$ once | 15 275 candidates (full), ≈ 0.5 MiB of bitmaps |
| Table query, precision, $k \le 4$ | $O\left(\lvert T \rvert \cdot \sum_k \left\lceil \binom{n}{k}/64 \right\rceil\right)$ per type | 21.2 µs measured at $k \le 4$; 10.25 µs on the corpus at $k \le 4$, 2.3× slower than the search |
| Current implementation | $O(\lvert P \rvert \cdot m \log m)$ allocations per type | 739–1427 µs measured |

Memory: the search needs 25 × 5 words of primitive masks and no table at all. The §4.4a table is
0.5 MiB at $K_{\max}=4$ and 8.5 MiB at $K_{\max}=6$; it stops being a "non-issue" when a target
exceeds the last built level (§4.5).

### 4.10 Integration plan for this repository

The repository is a line-by-line port of the Rust upstream and is gated by a byte-for-byte
differential test against it (`scripts/diff_oracle.py`, `scripts/verify_all.py`). Any change to
rounding output must therefore be **opt-in**:

1. Add a repo-local configuration field (not a `ConfigFlag`, whose order mirrors upstream's
   `CommandLineInferenceConfig`) — e.g. `InferenceConfig::type_rounding_algorithm`
   with values `UpstreamGreedy` (default) / `ExactMinimumCount` / `ExactPrecision`, plus a
   per-capability weight table **(default: the §4.6a table, not the uniform one)**, and — only if
   the table search of §4.4a is kept — a `type_rounding_max_cover_size`.
2. Keep `CapabilityVec` for the upstream path; add a parallel bitset path
   (`capability_bitset.hpp`) used by the new solver. Do not rewrite the upstream path in place —
   the differential gate is the contract.
3. Reuse the existing `RoundedIdx` output type so the printer, the `padding[N]` handling, the
   undefined-N rewrite and the signed/unsigned collapse keep working unchanged.
4. Add a unit test that, for the 25 primitive types, asserts the exact solver returns the
   primitive itself (upstream has the analogous `primitives_round_to_themselves` test).
   **[corrected 2026-11-13]** That test only holds on the **full** primitive set, for the
   precision objective, which is 25/25. On the dominance-reduced set it holds for 18/25 — the
   seven dropped primitives each round to their dominator — so the count-objective path needs its
   own expected answer for those seven (§4.3, §5.4).
5. Add a differential test that the new solver's output is a *supertype* of the upstream greedy's
   output on every fixture (soundness), and report the size difference (quality).
6. Add a unit test that the precision solver's over-coverage is never larger than the greedy's
   on the same input — the invariant that caught the dominance-reduction artefact (§4.3).
   **[corrected 2026-11-13]** The invariant holds for the *unweighted* objective; under §4.6a's
   weights the weighted cost must be compared, and the plain over-coverage can be up to one
   capability higher on a type where a spurious pointer is avoided. Compare
   $W(U(S) \setminus T)$, not $\lvert U(S) \setminus T \rvert$.
7. Add a unit test that the rounded union never carries `is_pointer` for a structural type without
   `pointer_to` (currently guaranteed only by `apply_to_structural_type` throwing, i.e. at the
   end of the pass rather than at the solver boundary), and the analogous float check.
   **[new 2026-11-13]**

---

## 5. Measurements

### 5.1 Setup

Prototype: `research/prototype/rounding_bench.cpp`; captured output: `research/prototype/results.txt`.
Verification pass (§5.4): `research/prototype/rounding_bb.cpp`, captured in
`research/prototype/results_bb.txt`.

* **Primitives:** the repository's real set (25), via
  `c_types::structural_types_for_all_primitive_c_types()`.
* **Capability universe:** 292 keys (5 × 64-bit words) — measured from the real primitive set.
* **Real corpus:** 32 structural types parsed from 11 `.trex.structural` dumps in this repository
  (`tests/e2e/*.structural`, `build-icx/*.structural`).
* **Synthetic corpus:** 20 000 types, each the union of 1–4 random primitives, then thinned to
  65 % of the capabilities ("only some operations were actually observed").
* **Baseline:** the repository's own `trex::round_up`, unmodified.
* **Control:** a bit-parallel re-implementation of the *same* upstream greedy.
* **Exact (count):** the R3 solver with `K_max = 4`, on the dominance-reduced primitive set.
* **Exact (count, full set):** the same solver on all 25 primitives — the dominance reduction
  preserves the minimum count but not the tightest cover (§4.3).
* **Exact (precision):** the R3 solver with the R6 objective — minimise over-coverage, then the
  number of primitives — on all 25 primitives, plus a brute-force reference scan and an
  unpruned scan for verification.
* Machine: Windows, MSVC 14.44, `/O2`.

### 5.2 Results

```
primitives: 25                       capability keys: 292 (5 words)
dominance reduction: 25 -> 18 (7 dropped)
precomputed candidates (reduced): k=1:18  k=2:153  k=3:816  k=4:3060    (cover table: 162.5 KiB)
precomputed candidates (full)   : k=1:25  k=2:300  k=3:2300 k=4:12650   (cover table: ~0.5 MiB)

real corpus (32 types)
  repo-greedy   1.000 primitives/type      over-coverage 5.88 capabilities
  bit-greedy    1.000 primitives/type      (identical to repo-greedy on every sample)
  exact(count)  1.000 primitives/type      over-coverage 5.72
  precision     1.000 primitives/type      over-coverage 5.72
  greedy above optimum: 0 %

synthetic corpus (20 000 types)
  repo-greedy   2.022 primitives/type      over-coverage 17.65 capabilities
  bit-greedy    2.022 primitives/type      (identical to repo-greedy on every sample)
  exact(count)  1.959 primitives/type      over-coverage 20.09 (reduced set) / 16.23 (full set)
  precision     1.961 primitives/type      over-coverage 16.21
  greedy above optimum: 6.25 % of types;  total primitives 40 439 -> 39 189 (-3.1 %)
  precision vs count: differ on 30 samples (0.15 %), each with one extra primitive
  precision never has more over-coverage than the greedy: 0 violations in 20 032 samples

time (20 032 types, one machine)
  upstream greedy round_up : 28 591 ms   (1 427 us/type)
  bit-parallel greedy      :    587 ms   (   29.3 us/type)   <- same algorithm, flat arrays
  exact solver (cold)      :     39 ms   (   2.0 us/type)
  precision solver (cold)  :    425 ms   (   21.2 us/type)   <- K_max = 4, full primitive set
  exact solver (memoised)  :   5.4 ms   (   0.268 us/type)

verification
  pruned vs unpruned precision scan : 0 mismatches (200 samples)
  bit-parallel vs brute-force scan  : 0 mismatches (200 samples)
  K_max = 6 gives results identical to K_max = 4 on every sample
```

(The timings are the only numbers that move between runs: repeats of the same command gave
1 415–1 427 / 28.3–29.3 / 1.9–2.0 µs per type for the first three lines. The counts and
histograms are bit-identical across runs.)

### 5.3 What these numbers do and do not show

**They show.**

1. The upstream greedy is **not** minimum-cardinality: 6.25 % of sampled types get a strictly
   larger union than necessary, and the overall primitive count is 3.1 % above the optimum.
2. The **algorithmic** gap (6.25 %) is much smaller than the **engineering** gap (1 427 µs vs
   2.0 µs per type — a factor of ~730). The current implementation's cost is dominated by
   `std::map` churn, not by the search.
3. A bit-parallel exact solver is **far faster than the current implementation** while returning
   a *provably minimal* union. The bit-parallel greedy control confirms the 50× speedup of the
   flat representation is independent of the algorithm change (it reproduces the upstream
   primitive counts exactly on all 20 032 samples).
4. The upstream greedy is **dominated** by the exact solver on *both* axes: 2.022 primitives and
   17.65 over-covered capabilities, against 1.961 and 16.21. There is no trade-off to make.
5. The dominance reduction of §4.3 is **not** value-preserving for the tightest cover: solving
   the same objective over the reduced set gives 20.09 over-covered capabilities, over the full
   set 16.23, with the same minimum count. The reduction must not be used with the precision
   objective — and it buys only table size even for the count objective.
6. The choice between the count objective and the precision objective is worth 0.02 over-covered
   capabilities and 0.002 primitives per type on this corpus (§4.6). The consequential choices
   are the *search* (exact vs. greedy), the *weights* on capability classes (§4.6a) and the
   *primitive set* (full vs. reduced).

**They do not show.**

1. Nothing about *end-to-end* decompilation quality: TRex's own evaluation scores the final types,
   not the rounding, and no public dataset with source-level type annotations is wired into this
   repository's test harness. The 6.25 % figure is about the *rounding step*, and whether a
   smaller union produces better decompiled C is an empirical question (§6).
2. Nothing about binaries larger than the fixtures: the real corpus is 32 types. The synthetic
   corpus is a *model* of observed behaviour, not ground truth; the real corpus exists to check
   that the two agree on realistic inputs, and they do (both give 1.000 primitives/type).
3. Nothing about the 5-primitive and 6-primitive corner cases in the real world: the synthetic
   model produces them, real samples do not.

### 5.4 Verification pass, 2026-11-13

Second prototype: `research/prototype/rounding_bb.cpp` (corpus, objective and verification
reused from `rounding_bench.cpp`, plus the §4.4b search); captured output:
`research/prototype/results_bb.txt`.

**Reproduction.** The `rounding_bench` run was rebuilt and repeated: every count, histogram and
verification line of §5.2 is bit-identical. Only the wall-clock numbers move with machine state
(739–1427 µs/type for the greedy, 10.0–21.2 µs/type for the table precision solver).

**Exactness of §4.4b.** 0 mismatches against the §4.4a precision solver on all 20 032 corpus
samples (equal union size and equal primitive count), and 0 mismatches on the 5 462 random
targets where the $K_{\max}=6$ table still had a cover. Weighted objective: 0 mismatches against
the table solver on 200 samples.

**Robustness of §4.4b.** Search nodes: mean 2.85 / max 42 (unweighted, corpus), mean 3.0 / max 88
(weighted, corpus), max 287 over 140 000 random targets at seven densities; a 1 000 000-node cap
was never reached. Mean coverer degree over the 292 capabilities is 1.73 (max 22).

**Speed (20 032 types, one machine).**

```
upstream greedy round_up        : 14 806.7 ms   (739.2 us/type)
bit-parallel greedy (control)   :    387.8 ms   ( 19.4 us/type, same counts as upstream)
exact search, §4.4b, unweighted :     88.8 ms   (  4.43 us/type)
exact search, §4.4b, weighted   :           —   (  3.54-4.94 us/type)
table precision solver, §4.4a   :    205.4 ms   ( 10.25 us/type, K_max = 4)
```

**Random-target comparison (140 000 targets, 7 densities, unweighted).** §4.4b 10.1 µs/type with 0
misses; §4.4a at $K_{\max}=6$ 133.1 µs/type with **118 219 misses**. The table is slower at every
density; the ratio grows from 5× at 2 % density to 33× at 100 % (7.1 / 38.0 and 8.3 / 273.4
µs/type, search / table), and it misses every target from 25 % density upward. The full-universe
target: §4.4b 1 node / 41.8 µs, §4.4a no cover at $K_{\max}=4$.

**Output contract.**

```
pointer capability on a non-pointer target (20 032 samples)
  upstream greedy                :     0
  exact minimum count            : 1 857
  exact minimum over-coverage    : 1 887   <- apply_to_structural_type would throw
  weighted (§4.6a)               :     0

float primitive on a non-float target (20 032 samples)
  upstream greedy                :     0
  exact minimum count            : 1 431
  weighted (§4.6a)               :     0

weighted search, quality (20 032-sample corpus)
  mean over-coverage 17.60, mean primitives 2.020   (greedy: 17.65 / 2.022)

self-round (each primitive as its own target)
  full primitive set, precision  : 25 / 25
  dominance-reduced set, count   : 18 / 25
```

**Not reproduced / still open.** Everything in §5.3 still holds. The 9.4 % pointer figure is
measured on the *synthetic* model of observed behaviour, not on a large real binary — the 32-type
real corpus contains no pointer leak in either algorithm, so it cannot confirm or refute the
rate. Whether a rounded `float` for a copied integer hurts the end-to-end score is untested; the
weight of 100 is a judgement call, exposed as a knob.

---

## 6. Evaluation plan for shipping a change

| Metric | Definition | Why |
|---|---|---|
| **Minimality** | \|rounded union\| vs. the true minimum (exact solver) | the quality claim of §4.4 |
| **Precision** | capabilities provided beyond the target (over-coverage) | TRex's behavioural-minimality goal (§1.5) |
| **Conservativeness** | distance in TIE's lattice metric | borrowed from TIE (NDSS'11) for comparability with prior work |
| **Soundness** | rounded type ⊇ observed type, for every variable | non-negotiable; TRex's core claim |
| **End-to-end type quality** | the paper's own scoring of emitted C types | the metric TRex uses; the only one that reflects user-visible benefit |
| **Runtime** | rounding wall-clock per type and per binary | W4 shows this is currently ~1.4 ms/type |
| **Output contract** | union carries `is_pointer`/`is_code`/float capability the target lacks | catches the 9.4 % / 7.1 % leaks of §4.6a before `apply_to_structural_type` throws |
| **Search size** | nodes per type, and the max over a binary | the §4.4b worst case, so a primitive-set change that destroys the propagation is visible |

Procedure: (i) run the existing differential gate to confirm the upstream path is untouched;
(ii) re-run the full corpus with the new solver behind the config flag and compare all eight
metrics; (iii) check the golden files in `tests/e2e/golden/` and the `.trex.c` outputs for
changed unions, and inspect a sample by hand — a smaller union is not automatically a *better*
type; (iv) cross-check the weighted solver against the Caprara–Fischetti–Toth implementation
(bibliography item 20) on synthetic 25 × 292 instances generated from the real capability
matrix.

---

## 7. Risks, caveats, open questions

* **The output changes.** Switching to the exact solver changes emitted types (6.25 % of sampled
  types change their primitive count; the over-coverage changes on more). That may improve or
  hurt end-to-end scores; the objective must be validated before the default flips. Hence the
  config flag (§4.10).
* **Exactness has a price in memory and startup — but not with §4.4b.** The precomputed tables of
  §4.4a are ~0.5 MiB for the full primitive set at `K_max = 4` (≈ 8.9 MiB at `K_max = 6`) and
  take a few hundred milliseconds to build. The §4.4b search needs 25 × 5 words and no build
  step, so it can be used from the first variable; the tables are only worth keeping as an
  oracle.
* **Multi-set semantics.** The current containment test compares *counts*. The exact solver uses
  set semantics (a capability is covered if some selected primitive provides it). These agree for
  the target (all target counts are 1), but any change that allows multi-count targets would
  need the count-aware variant.
* **Padding semantics.** `padding[N]` is an upstream concept tied to the printer; making padding
  a virtual set in the objective changes what "minimal" means and must be checked against the
  printer's expectations.
* **The dominance reduction is not value-preserving.** It preserves the minimum count but not
  the tightest cover (§4.3, §5.2 point 5). Any implementation that reuses the reduced primitive
  set for the precision objective will silently produce worse types than the greedy on 5 650 of
  20 032 samples — a plausible-looking optimisation that costs 3.9 over-covered capabilities
  per type.
* **The `K_max` cap is only validated empirically, and it does bind. [corrected 2026-11-13]** The
  count objective terminates for any coverable target, but termination is not free: it materialises
  every subset up to the minimum cover size, and the whole-universe target needs $k = 18$, i.e.
  ~3 GiB (§4.5). The precision objective is exact only over the built levels, and `K_max = 6` was
  bit-identical to `K_max = 4` on the 20 032 corpus samples — but `K_max = 6` still misses 84 % of
  uniformly random targets (§5.4). The failure mode is "no cover found at this level", not a
  wrong answer, so it is safe but lossy; §4.4b removes the cap entirely.
* **The weight table is a judgement call. [new 2026-11-13]** §4.6a is calibrated so that the
  objective cannot produce a type the phase's own output path rejects (`is_pointer`) and does not
  switch capability category (float for an integer). The magnitudes beyond `is_pointer` — 10⁴ for
  code, 100 for float, 10 for the weak flags, 2 for unsigned — are not measured against an
  end-to-end score, only against the leak counters of §5.4. They are exposed as a knob for that
  reason.
* **Open question — is a union even the right output?** Retypd's "union vs. generic type"
  policy and TYGR's vocabulary classification suggest the union is one of several defensible
  outputs; a "single best primitive, else union" policy with an explicit generic-type fallback
  is worth measuring.
* **Closed question — what is the right objective?** This note originally called it "the single
  most consequential choice in this note". It is not: over the same primitive set the count
  optimum and the precision optimum differ on 0.15 % of types and by 0.02 over-covered
  capabilities (§4.6, §5.2). The consequential choices are searching exactly instead of greedily,
  weighting the capability classes so the objective respects the output contract (§4.6a), and not
  discarding primitives. The objective should still be stated explicitly — it is the contract the
  output is measured against — but it is not where the remaining engineering risk is.

---

## 8. Bibliography

All URLs below were fetched during this research. "Supports" states the single claim each source
is cited for.

**Type reconstruction for binaries**

1. J. Bosamiya, M. Woo, B. Parno. *TRex: Practical Type Reconstruction for Binary Code.* USENIX
   Security '25, pp. 6897–6915. <https://www.usenix.org/system/files/usenixsecurity25-bosamiya.pdf>
   (landing page: <https://www.usenix.org/conference/usenixsecurity25/presentation/bosamiya>;
   artifact appendix: `usenixsecurity25-appendix-bosamiya.pdf`, Zenodo DOI 10.5281/zenodo.15611994).
   *Supports:* type rounding is NP-hard by reduction from Set Cover (§3.3.5); the greedy of
   Appendix C; the "most precise primitive available" rationale (§5.1).
2. T. Lee, G. Avgerinos, D. Brumley. *TIE: Principled Reverse Engineering of Types in Binary
   Programs.* NDSS 2011. <https://www.ndss-symposium.org/wp-content/uploads/2017/09/lee.pdf>
   *Supports:* lattice-interval output with an analyst-chosen bound; conservativeness/precision
   metrics usable as a scoring vocabulary.
3. M. Noonan, A. Loginov, D. Cok. *Polymorphic Type Inference for Machine Code.* PLDI 2016.
   <https://arxiv.org/abs/1603.05495> *Supports:* sketch-based inference with an explicitly
   heuristic final "resolution to C types" phase (union vs. generic type; specialisation).
4. L. Zhang et al. *OSPREY: Recovery of Variable and Data Structure via Probabilistic Analysis for
   Stripped Binary.* IEEE S&P 2021. DOI
   <https://doi.org/10.1109/SP40001.2021.00051> *Supports:* selecting the *most probable* nominal
   type (a probabilistic rather than combinatorial selection criterion).
5. C. Zhu et al. *TYGR: Type Inference on Stripped Binaries using Graph Neural Networks.* USENIX
   Security '24. <https://www.cis.upenn.edu/~alur/Usenix-Security24.pdf> *Supports:* type
   selection as classification over a fixed type vocabulary.
6. I. Smith. *BinSub: The Simple Essence of Polymorphic Type Inference for Machine Code.* SAS 2024.
   <https://arxiv.org/abs/2409.01841> *Supports:* lattice/bi-unification formulation for merging
   constraints across uses.
7. Y. Chen et al. *RecStruct: Recovering Nested Struct Types from Stripped Binaries via
   Stack-Driven Unification.* USENIX Security '26.
   <https://www.usenix.org/system/files/usenixsecurity26-chen-yuxin.pdf> *Supports:* stack-driven
   union-find for nested layouts; TRex's nesting **precision** is high but its **recall** is ≤ 0.94 %.
8. Y. Wang et al. *TypeForge: Synthesizing and Selecting Best-Fit Composite Data Types for
   Stripped Binaries.* IEEE S&P 2025. DOI <https://doi.org/10.1109/SP61157.2025.00193>
   *Supports:* a synthesis-then-selection two-phase design for choosing among candidate type
   declarations.
9. K. Troshina, Y. Derevenets, A. Chernov. *Reconstruction of Composite Types for
   Decompilation.* SCAM 2010. DOI <https://doi.org/10.1109/SCAM.2010.24> *Supports:* the
   pre-TRex line of work on recovering a union of primitives per variable.
10. E. Dolgova, A. Chernov. *Automatic Type Reconstruction in Disassembled C Programs.* WCRE 2008.
    DOI <https://doi.org/10.1109/WCRE.2008.20> *Supports:* lattice iteration to the most specific
    primitive type.
11. J. Zhao, H. Pu, S. Jeong, C. Ahn, H. Kim. *CuLifter: Lifting GPU Binaries to Typed IR.*
    arXiv:2604.27486 (ASPLOS 2026). <https://arxiv.org/abs/2604.27486> *Supports:* constraint
    propagation with conflict detection as a type-recovery mechanism for GPU binaries.
    *(The arXiv id quoted in the earlier chat — 2608.24955 — is a decompilation survey, not
    CuLifter.)*
12. M. R. Arefin, D. Vrecenar, R. Mulder. *Type recovery in stripped binaries: a comprehensive
    survey of inference tools and methods.* Automated Software Engineering 33(4):128, 2026.
    <https://link.springer.com/article/10.1007/s10515-026-00677-y> *Supports:* landscape of 50
    type-recovery tools and their methods.

**Set cover: approximation**

13. V. Chvátal. *A Greedy Heuristic for the Set-Covering Problem.* Mathematics of Operations
    Research 4(3):233–235, 1979. DOI <https://doi.org/10.1287/moor.4.3.233> (author copy:
    <https://people.stfx.ca/tjsmith/lec/W23CSCI435/Chv79.pdf>) *Supports:* the greedy heuristic's
    `H(d)`-factor guarantee (`d` = size of the largest set) and the weighted cost-ratio greedy,
    which extends Johnson–Lovász. Note the title is "greedy **heuristic**" and the algorithm is
    cost-ratio greedy, not LP-based — the LP/fractional result is Lovász 1975 (item 24).
14. U. Feige. *A threshold of ln n for approximating set cover.* JACM 45(4):634–652, 1998;
    preliminary version STOC '96. DOI <https://doi.org/10.1145/285055.285059> (author copy:
    <https://thibaut.horel.org/submodularity/papers/feige1998.pdf>; STOC '96:
    <https://doi.org/10.1145/237814.237977>) *Supports:* set cover cannot be approximated within
    `(1−ε)ln n` unless `NP ⊆ TIME(n^{O(log log n)})` — i.e. no polynomial algorithm beats the
    greedy's ratio by more than O(log log n), so approximating better is a dead end.
15. P. Slavík. *A Tight Analysis of the Greedy Algorithm for Set Cover.* Journal of Algorithms
    25(2):237–254, 1997. DOI <https://doi.org/10.1006/jagm.1997.0887> *Supports:* the greedy's
    ratio is ln n − ln ln n + Θ(1).
16. R. Hassin, A. Levin. *A Better-Than-Greedy Approximation Algorithm for the Minimum Set Cover
    Problem.* SIAM J. Comput. 35(1):189–200, 2005. DOI
    <https://doi.org/10.1137/S0097539704444750> *Supports:* a "regret" modification of the greedy
    improves the H_k ratio for k-set cover.
17. A. Levin, U. Yovel. *Uniform unweighted set cover: The power of non-oblivious local search.*
    arXiv:0906.1557, 2009. <https://arxiv.org/abs/0906.1557> *Supports:* local search improves
    on the greedy's ratio (1.5+ε → 1.4583+ε in the (2,4) case).

**Set cover: exact methods and bounds**

18. A. Caprara, M. Fischetti, P. Toth. *A Heuristic Method for the Set Covering Problem.*
    Operations Research 47(5):730–743, 1999. DOI <https://doi.org/10.1287/opre.47.5.730> *Supports:*
    the reference Lagrangian heuristic + branch-and-bound for set covering (body text not fetched;
    bibliographic data and content summary verified through item 19).
19. A. Caprara, P. Toth, M. Fischetti. *Algorithms for the Set Covering Problem.* Annals of
    Operations Research 98(1):353–371, 2000. DOI
    <https://doi.org/10.1023/A:1019225027893> (preprint:
    <https://www.dei.unipd.it/~fisch/papers/survey_set_covering_problem.pdf>) *Supports:* that the
    the exact state of the art for set covering is branch-and-bound with LP/Lagrangian bounds, and the
    concrete reduction rules used in §4.3 (drop a column whose capability set is contained in
    another's; drop a row covered by a smaller row; force a column that is the only cover of a
    row).
20. F. Cavaliere. *AC-CFT: implementation of the Caprara–Fischetti–Toth algorithm for the Set
    Covering problem.* <https://github.com/c4v4/cft> *Supports:* an existing, reusable C++
    implementation of the Lagrangian/dual-ascent set-cover solver, usable as a **reference oracle**
    for validating a weighted tie-break implementation (§6).
21. G. L. Nemhauser, L. E. Trotter, L. A. Wolsey. *Set covering, packing and partitioning
    problems.* Mathematical Programming Studies, 1974. DOI
    <https://doi.org/10.1007/bfb0120689> *Supports:* the reduction ("crowded element", dominated
    set) rules that justify the dominance reduction of §4.3.
22. M. L. Fisher, P. Kedia. *Optimal Solution of Set Covering/Partitioning Problems Using Dual
    Heuristics.* Management Science 36(6):674–688, 1990. DOI
    <https://doi.org/10.1287/mnsc.36.6.674> *Supports:* dual-based lower bounds for set covering.
23. T. Achterberg. *SCIP: solving constraint integer programs.* Mathematical Programming
    Computation 1(1):1–32, 2009. DOI <https://doi.org/10.1007/s12532-008-0001-1> *Supports:* an
    open-source branch-and-cut solver suitable for the `min 1ᵀx s.t. Ax ≥ b` instance.
24. L. Lovász. *On the ratio of optimal integral and fractional covers.* Discrete Mathematics
    13(4):383–390, 1975. DOI <https://doi.org/10.1016/0012-365X(75)90058-8> (bibliographic data
    verified via Wolsey 1982's reference list; full text not accessible) *Supports:* the
    LP/fractional relaxation behind the `ln n` bound and the dual bounds of §4.5.
25. L. A. Wolsey. *An analysis of the greedy algorithm for the submodular set covering problem.*
    Combinatorica 2(4):385–393, 1982. DOI <https://doi.org/10.1007/BF02579435> *Supports:* the
    greedy's `H(max_j z({j}))` guarantee for submodular covering, which contains the integer
    set-covering case.
26. J. M. M. van Rooij, H. L. Bodlaender. *Design by Measure and Conquer, A Faster Exact
    Algorithm for Dominating Set.* STACS 2008. <https://arxiv.org/abs/0802.2827> (DOI
    <https://doi.org/10.4230/LIPIcs.STACS.2008.1329>) *Supports:* exact exponential algorithms for
    a Set Cover modelling of Dominating Set with base ≈ 1.5 in the *universe* size — the wrong
    parameterisation here (§3.2).
27. J. Nederlof. *Finding Large Set Covers Faster via the Representation Method.* ESA 2016. DOI
    <https://doi.org/10.4230/LIPIcs.ESA.2016.69> *Supports:* the `O*(2^m)` DP over the number of
    *sets* `m` (and the `O*(2^{0.3399m})` variant) — the parameterisation that makes this problem
    tractable (§3.2, §4.4).
28. R. Krauthgamer, O. Trabelsi. *The Set Cover Conjecture and Subgraph Isomorphism with a Tree
    Pattern.* arXiv:1711.08041 (STACS 2019, DOI
    <https://doi.org/10.4230/LIPIcs.STACS.2019.45>) *Supports:* that the fastest known general
    algorithm runs in `O(mn2^n)` and the belief that no `2^{(1−ε)n}` algorithm exists — the
    reason the universe axis must be avoided.

**Parallel / GPU covering problems**

29. G. E. Blelloch, R. Peng, K. Tangwongsan. *Linear-Work Greedy Parallel Approximate Set Cover and
    Variants.* SPAA '11. <https://www.cs.cmu.edu/~guyb/papers/BPT11.pdf> (DOI
    <https://doi.org/10.1145/1989493.1989497>) *Supports:* the MaNIS abstraction for parallelising
    one large greedy instance.
30. P. Yamout, K. Barada, A. Jaljuli, A. E. Mouawad, I. El Hajj. *Parallel Vertex Cover Algorithms
    on GPUs.* IPDPS 2022. <https://arxiv.org/abs/2204.10402> (DOI
    <https://doi.org/10.1109/IPDPS53621.2022.00028>) *Supports:* GPU branch-and-reduce over a
    covering problem works around a *narrow, imbalanced* search tree with a per-block local stack
    plus a global worklist, and a degree-array graph layout; it does **not** use a
    bitmask/sets-per-thread formulation, so there is no published GPU-set-cover precedent to copy.
31. L. Dhulipala, M. Dinitz, J. Łącki, S. Mitrović. *Parallel Set Cover and Hypergraph Matching
    via Uniform Random Sampling.* DISC 2024. <https://arxiv.org/abs/2408.13362> (DOI
    <https://doi.org/10.4230/LIPIcs.DISC.2024.19>) *Supports:* model-independent parallel set cover
    for very large instances.
32. C. Grunau, S. Mitrović, R. Rubinfeld, A. Vakilian. *Improved Local Computation Algorithm for
    Set Cover via Sparsification.* SODA 2020. <https://arxiv.org/abs/1910.14154> (DOI
    <https://doi.org/10.1137/1.9781611975994.181>) *Supports:* sparsification as a way to shrink the
    candidate set — the same idea as the dominance reduction of §4.3.
33. A. Uzrad. *Engineering Algorithms for Dynamic Greedy Set Cover.* arXiv:2604.03152, 2026
    (preprint). <https://arxiv.org/abs/2604.03152> *Supports:* dynamic set cover for incremental
    updates, and the practical warning that asymptotically-tuned algorithms can be slower.

**Exact search: branching rules (added 2026-11-13)**

34. D. E. Knuth. *Dancing links.* arXiv:cs/0011047, 2000. <https://arxiv.org/abs/cs/0011047>
    *Supports:* Algorithm X's depth-first exact-cover search and its explicit "cover a fixed
    square" branching mode, chosen by a combined heuristic — the root of §4.4b's
    branch-on-the-most-constrained-capability rule (adapted from disjoint cover to covering).
35. E. Demirović, T. Le Calvar, N. Musliu, K. Inoue. *An Exact Algorithm for Unicost Set
    Covering.* TU Wien / NII technical paper, 2016.
    <https://www.dbai.tuwien.ac.at/user/demir/papers/An%20Exact%20Algorithm%20for%20Unicost%20Set%20Covering.pdf>
    *Supports:* branching on the *most constrained elements* — the elements coverable by the fewest
    sets — together with set-subsumption and set-redundancy propagation for exact unicost set
    cover; the direct precedent for §4.4b. (No proceedings version was located; the paper
    describes itself as ongoing work.)

---

## Appendix A — Incidental observations about this repository

These came out of the work and are not part of the recommendation, but they are worth recording.

1. **`trex::parse_serializable_structural_types` does not link from outside the library.** The
   header (`include/trex/serialize_structural.hpp`) exposes the parser and declares
   `detail::parse_serialize_impl`, but the definition lives only in
   `src/trex/serialize_structural.cpp`, and only the *class* template is explicitly instantiated
   there — never the free function. Any external user of the header API gets
   `LNK2019: unresolved external symbol ... parse_serialize_impl<ExternalVariable>`
   (reproduced in `research/prototype/README.md`). The prototype therefore parses
   `.trex.structural` dumps itself.
2. **`cap_upper_bound_sizes` is keyed by `(size_t, size_t)` with a constant second component.**
   The pair key is an artefact of the port; a plain `size_t` key would halve the map's node size
   for that class.
3. **Padding is decided before the search**, so the reported union size and the emitted type are
   computed over different problems (padding is not counted in the objective). See §4.7.
4. **The upstream Rust comment already concedes the algorithm is not optimal**
   (`third_party/trex/trex/src/type_rounding.rs`: "does something more convenient (although not
   necessarily optimal)"), which is a useful anchor when proposing a change upstream.
5. **[new 2026-11-13] The greedy's pointer safety is accidental.** `compare_expensiveness_to`
   compares `cap_is_pointer` first and the elimination loop runs the sorted order backwards, so a
   pointer capability is always the first candidate for deletion. Nothing documents this as a
   requirement, and `apply_to_structural_type` enforces the result only by throwing. Any
   replacement optimiser inherits the requirement, not the ordering (§4.6a).

## Appendix B — Reproducing the measurements

```bat
research\prototype\build.bat
research\prototype\rounding_bench.exe ^
  --structural tests\e2e\fixture.exe.trex.structural ^
  --structural tests\e2e\interproc.exe.trex.structural ^
  --structural build-icx\cpp_noagg.structural ^
  --structural build-icx\cpp_nosize.structural ^
  --structural build-icx\cpp_nr1b.structural ^
  --structural build-icx\msvc_s2.structural ^
  --structural build-icx\rust_noagg.structural ^
  --structural build-icx\rust_nosize.structural ^
  --structural build-icx\tmp_cpp1.structural ^
  --structural build-icx\tr1.structural ^
  --structural build-icx\tr2.structural ^
  --synthetic 20000 --thin 0.65 --max-k 4
```

Captured output: `research/prototype/results.txt`. The same command with `--max-k 6` (which
produces identical results and is the evidence that the `K_max` cap is not binding) is captured
in `research/prototype/results_maxk6.txt`.

The branch-and-bound prototype (§4.4b, §5.4) builds the same way and adds `--dump-matrix`,
`--self-round` and `--fuzz N` modes:

```bat
cl /nologo /std:c++20 /EHsc /O2 /MD /I include /c research\prototype\rounding_bb.cpp ^
   /Fo:research\prototype\obj\
link /nologo research\prototype\obj\*.obj /OUT:research\prototype\rounding_bb.exe
research\prototype\rounding_bb.exe --dump-matrix
research\prototype\rounding_bb.exe --self-round
research\prototype\rounding_bb.exe --fuzz 20000
research\prototype\rounding_bb.exe --structural tests\e2e\fixture.exe.trex.structural ^
  --synthetic 20000 --thin 0.65
```

(`rounding_bench.obj` defines `main` too, so the link step for `rounding_bb.exe` must exclude it
if both have been compiled into the same object directory.) Captured output:
`research/prototype/results_bb.txt`; the same run with `BB_UNWEIGHTED=1` gives the unit-weight
numbers cited in §4.6a and §5.4.
