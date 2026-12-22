# trexida — TRex type reconstruction for IDA Pro

`trexida` recovers C types for the variables of a stripped binary and writes them back into the
IDA database. It is a C++20 port of [TRex](https://github.com/secure-foundations/trex) —
[*TRex: Practical Type Reconstruction for Binary Code*](https://www.usenix.org/conference/usenixsecurity25/presentation/bosamiya),
USENIX Security '25 — whose frontend is **Hex-Rays microcode** instead of Ghidra P-Code: IDA
decompiles a function, the plugin lifts that microcode into TRex's IL, the ported inference engine
reconstructs structural types (aggregates, pointers, integers) and the result is reported,
exported and applied to the database.

```console
$ trex_port_cli.exe from-ghidra tests/fixtures/lifted/test-linked-list-slot2.lifted \
                              tests/fixtures/lifted/test-linked-list-slot2.vars
...
// n@getlast@00100000 : t1*
// nxt@getlast@00100000 : t1*

struct t1 {
  int32_t field_0;
  t1* field_8;
};
```

Status: the port runs end to end — microcode frontend, inference core, report, file export and
write-back are implemented (port steps S0–S9), plus an inter-procedural propagation pass that the
upstream tool does not have. Correctness of the core is pinned to the Rust original by a
differential gate over the vendored upstream (see [Verification](#verification)).

## How it works

```mermaid
flowchart LR
  A["Hex-Rays microcode<br/>(MMAT_LVARS)"] --> B["IDA frontend<br/>src/frontends/ida"]
  B --> C["TRex IL<br/>include/trex/il.hpp"]
  C --> D["infer_structural_types<br/>SSA + structural constraints"]
  D --> E["inter-procedural joins<br/>src/analysis"]
  E --> F["colocation + aggregate analysis<br/>type rounding"]
  F --> G["serialization<br/>structural text + C-like printer"]
  G --> H["variable report<br/>.trex.vars.tsv"]
  G --> I["write-back<br/>types into the IDB"]
  G --> J["export<br/>.trex.structural, .trex.c"]
```

| Stage | Where | Notes |
|---|---|---|
| Lifting | `src/frontends/ida/ida_lift.cpp` | Microcode at `MMAT_LVARS` → TRex IL (`Load(Deref(IntAdd(base, const)))` is the shape the co-location analysis depends on). Every emitted instruction is validated with the ported IL validator; anything the microcode cannot express becomes an `UnderspecifiedOutputModification` fallback and is counted, with a per-reason histogram in the log. |
| Inference | `src/trex/` | Module-for-module port of upstream: SSA, reaching definitions, global value numbering, constant folding, structural types, co-location (`starts_at_analysis`), aggregate analysis, type rounding, serialization, C-like printer, `-Z` config flags. |
| Inter-procedural pass | `src/analysis/interproc.cpp` | Joins the types of variables linked by a direct call — callee parameters, returned values, arguments passed by address — aggregated across the call sites of the same callee. On by default; see [Inter-procedural propagation](#inter-procedural-propagation). |
| Write-back | `src/plugin/type_plan.cpp`, `src/plugin/ida_types.cpp` | Plans the recovered offsets/extents from the printer's structured types, installs them as native local types (`tinfo_t` / `create_udt` / `set_named_type`, no C text round trip), then sets them on the variables with `modify_user_lvar_info` and marks the functions dirty. |

The core (`trex_core`) is IDA-free: it builds and runs without the SDK, which is what makes the
unit tests and the differential gate possible outside IDA.

## Layout

| Path | Role |
|---|---|
| `include/trex/` | Public core headers (IDA-free). One header per ported upstream module. |
| `src/trex/` | Core implementation — IL, SSA, inference, rounding, serialization, printer. |
| `src/frontends/ida/` | Hex-Rays microcode → TRex IL, plus the variable/base-type report. |
| `src/frontends/lifted/` | Parser and lifter for the Ghidra-style textual listings the tests use. |
| `src/analysis/` | Inter-procedural type propagation (extension over upstream). |
| `src/plugin/plugin.cpp` | The IDA plugin: actions, report, export, write-back. |
| `tools/port_cli.cpp` | Upstream-compatible CLI (`from-ghidra …`), used by the differential gate. |
| `tests/` | Unit tests (`harness.hpp`), fixtures, and the IDA end-to-end drivers. |
| `scripts/` | Build, syntax-check and verification scripts. |
| `third_party/trex/` | Vendored upstream Rust tree (the oracle used by the differential gate). The pinned commit is the submodule gitlink; `git submodule status` prints it. |

## Requirements

| | |
|---|---|
| OS / arch | Windows x64 (`ida.lib`), Linux x64 (`libida.so`) and macOS x86_64 + arm64 (one universal `libida.dylib`); all `__EA64__`. The SDK stub directory is `lib/<arch>_<plat>_64`, spelled with the compiler in it (`x64_win_vc_64`, `x64_linux_gcc_64`, `x64_mac_clang_64`) in the SDK tags before v9.3.0-sdk.2. |
| IDA | IDA Pro 9.x **with the decompiler** — without it the plugin refuses to load (`PLUGIN_SKIP`). Developed and verified against 9.4. |
| IDA SDK | A checkout of the public [HexRaysSA/ida-sdk](https://github.com/HexRaysSA/ida-sdk); the plugin builds from `v9.2` upward. Point `IDASDK` at it (the build reads `${IDASDK}/src`). **The SDK must be the tag matching the IDA you run** — the decompiler handshake (`init_hexrays_plugin()`) compares a compile-time `HEXRAYS_API_MAGIC` against the running IDA, so a mismatched pair loads nothing and reports `no decompiler available` even with a valid license and the decompiler present. |
| Compiler | Visual Studio 2022 (MSVC) or Intel oneAPI DPC++/C++ (`icx-cl`, MSVC-compatible driver) on Windows; GCC or Clang on Linux and macOS. |
| Build tools | CMake ≥ 3.25, Ninja. |
| Tests | Python 3 (stdlib only) and an installed IDA (`IDADIR`) for the end-to-end stages. |
| Differential gate | A Rust toolchain — only `scripts/diff_oracle.py` needs it. |

The C++ core targets C++20 with exceptions enabled (`/EHsc`, the core reports invariant violations
by throwing, see `include/trex/error.hpp`) and the static CRT
(`CMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded`).

## Build

The SDK is located via the `IDASDK` environment variable (the SDK root, e.g.
`E:\dev\ida-sdk-9.4\ida-sdk-9.4.0-sdk.1`, or the `src/` directory inside it — either is accepted).
Set `IDADIR` to deploy the built DLL into IDA's `plugins/` directory.

```bat
set IDASDK=E:\dev\ida-sdk-9.4\ida-sdk-9.4.0-sdk.1
set IDADIR=E:\ida pro 9.4

cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

The CMake script auto-resolves the SDK root to its `src/` directory. To point CMake at a layout
that does not follow the convention above, pass `-DIDA_SDK_DIR=<root>` (auto-appends `/src`) or
`-DIDA_SDK_SRC_DIR=<src>` (used verbatim). Omit `IDADIR` to build without deploying. If `IDASDK`
in the environment differs from the SDK the build directory was configured with, the configure
stops with an error instead of building against the cached one — delete the build directory or
pass `-DIDA_SDK_DIR=` / `-DIDA_SDK_SRC_DIR=` explicitly.

`scripts\build-*.bat` are thin wrappers around the same configure+build. They carry **no
machine-specific paths** except the two they let you override: `VCVARS` (MSVC's `vcvars64.bat`)
and `IDEVARS` (oneAPI's `setvars.bat`). They read `IDASDK`/`IDADIR` from the environment via the
shared `scripts\buildenv.bat`, print the SDK they resolved, and stop with an explanation instead
of configuring against a stale CMake cache. `build-icx.bat` and `build-dbg.bat` additionally call
oneAPI's `setvars.bat`; set `IDEVARS` if it is not at `D:\Intel\oneAPI\setvars.bat`.

The `.bat` wrappers are Windows-only; on Linux and macOS the two `cmake` commands above are the
whole build (GCC or Clang). The plugin is written to the build directory as `trexida.so` /
`trexida.dylib` (`trexida.dll` on Windows) and links the SDK stub of its own platform and
architecture. On macOS, `-DCMAKE_OSX_ARCHITECTURES="x86_64;arm64"` produces the universal binary
the plugin repository requires: CMake merges the per-architecture stubs with `lipo` at configure
time, so one `trexida.dylib` serves both architectures.

| Script | Purpose |
|---|---|
| `scripts\build-icx.bat` | Release build with `icx-cl` — the configuration the port is developed against. |
| `scripts\build-msvc.bat` | Release build with MSVC — cross-check that isolates port bugs from compiler bugs. |
| `scripts\build-dbg.bat` | `RelWithDebInfo` build of `trex_unit_tests` only, for debugging under a debugger. |
| `scripts\check.bat <file.cpp>` | Syntax-check a single translation unit with `icx-cl` without touching a build directory. |

Targets:

| Target | What it is |
|---|---|
| `trex_core` | The IDA-free inference core. |
| `trex_interproc` | Inter-procedural propagation (links the core). |
| `trex_ref_frontend` | Ghidra-text frontend used by the CLI and the tests. |
| `trex_port_cli` | CLI mirroring upstream `from-ghidra` (deliberately does **not** link `trex_interproc`, so the differential gate exercises the untouched upstream path). |
| `trex_unit_tests` | Unit tests (IDA-free, run anywhere). |
| `trexida` | The plugin DLL. |

When `IDA_INSTALL_DIR` is set, the plugin is copied to `<IDADIR>\plugins\` after each build. A copy
in `%APPDATA%\Hex-Rays\IDA Pro\plugins` shadows `<IDADIR>\plugins` (IDA searches the user
directory first), so the build refreshes that copy too when it finds one.

Windows keeps a loaded DLL mapped until the process exits, so if an IDA instance has the plugin
loaded the deploy step fails with `Error copying file … to <IDADIR>/plugins/`. Close that instance
(or configure without `IDA_INSTALL_DIR`) and the next build copies cleanly.

## Install

1. Copy `trexida.dll` into `<IDADIR>\plugins\`, or into
   `%APPDATA%\Hex-Rays\IDA Pro\plugins\` for a single-user install.
2. Start IDA and open a database. The log line `[trexida] loaded v1.7.0 (built …)` and the
   `Edit/Plugins/TRex` submenu confirm the plugin is active.

Replacing the DLL needs a fresh IDA process: the loaded image stays mapped until the instance
exits (which is also why the post-build deploy fails while IDA holds the plugin, see
[Build](#build)).

### Install from the plugin repository

The repository publishes one plugin archive per IDA minor, each with its own plugin name and its
own `idaVersions` pin, because a DLL built against one ida-sdk tag does **not** load in another
IDA minor: `init_hexrays_plugin()` compares a compile-time magic against the running IDA and
refuses the handshake on a mismatch (see `no decompiler available` below).

| IDA | Plugin name | Install |
|---|---|---|
| 9.2 | `trexida-9-2` | `hcli plugin install trexida-9-2` |
| 9.3 | `trexida-9-3` | `hcli plugin install trexida-9-3` |
| 9.4 | `trexida-9-4` | `hcli plugin install trexida-9-4` |

Pick the archive that matches the IDA you run; HCLI installs the one whose `idaVersions` matches
the running IDA. The archives are attached to the GitHub releases of this repository, and
`scripts/package_plugin.py` builds them from the plugin binaries and `ida-plugin.json`. The plugin
name is the install directory, so it may only hold letters, digits, underscores and hyphens —
the minor's dot is written as a hyphen (`trexida-9-4`), which is what `hcli plugin lint` accepts.

Each archive is *fat*: it holds `trexida.dll`, `trexida.so` and `trexida.dylib` next to a single
`ida-plugin.json`. `entryPoint` is the bare `trexida` (IDA appends the extension of the platform it
runs on), and `platforms` lists exactly the platforms the archive carries. The macOS binary keeps
the plain `trexida.dylib` name because IDA does not support the per-architecture `_x86_64.dylib` /
`_aarch64.dylib` names yet, and it ships arm64-only, so its `platforms` entry is `macos-aarch64`.
`scripts/package_plugin.py` reads each binary's own header, so an archive can only advertise the
architectures it actually contains.
### `no decompiler available`

The plugin calls `init_hexrays_plugin()`, which broadcasts a magic number and expects the installed
decompiler to answer with it. Two failures look identical in older builds, so the plugin now names
the cause in the output window:

* `no Hex-Rays decompiler plugin is installed … a license is required` — `hexx64.dll`/`hexarm.dll`/…
  is missing from the plugins directory, or no license is present. Install the decompiler.
* `IDA 9.4 is running a decompiler, but this build speaks hexrays magic 0xDEC0DE00000004 …` — the
  decompiler is fine; the DLL was compiled against a *different* ida-sdk tag than the IDA you run
  (the magic changes between SDK releases, e.g. `…04` is the 9.3 SDK and `…05` the 9.4 SDK).
  Rebuild against the matching tag: IDA 9.4 → `v9.4.0-sdk.1`.

## Use
Everything lives in the **Edit/Plugins/TRex** submenu. The same operations are reachable from
IDAPython as `ida_idaapi.load_and_run_plugin("trexida", <arg>)`, which is how the headless tests
drive them.

Right-clicking inside the pseudocode view adds a **TRex** submenu to the context menu, holding
the same eleven operations; the two diagnostics rows sit one level deeper under **Diagnostics**.
The actions are the very ones registered for the menu, so both surfaces always stay in sync.

Clicking the plugin's own **Edit/Plugins** entry (or running `trexida` with no argument from a
script that uses `load_and_run_plugin`) opens a modal **TRex operations** chooser listing every
row below; pick one and the same body runs as if you had clicked its menu action. In `-A` batch
mode `run(0)` keeps the diagnostics-probe meaning (no chooser is available headless).
| Menu action | `run()` arg | Effect |
|---|---|---|
| Reconstruct & apply types (current function) | `1` | Lifts and analyses the function under the cursor plus its direct callees (bounded at 32 functions) and writes the inferred types into the database. In the GUI this is also what the plugin's own entry in the plug-in list runs. |
| Reconstruct & apply types (all functions) | `2` | Whole database, with a wait box and a working **Cancel** between functions; the inferred types are written into the database as well. |
| Show last type reconstruction | `3` | Prints the variable report, the C-like types and the structural types to the message window. |
| Export last results to files | `4` | Writes `<database>.trex.structural`, `<database>.trex.c`, `<database>.trex.vars.tsv`. |
| Dump IL of current function (diagnostics) | `5` | Prints the lifted IL and the variable/base-type report, and validates every emitted instruction. |
| Toggle inter-procedural propagation | `6` | Flips the propagation pass for the next reconstruction. |
| Reconstruct & apply types (current function + call tree) | `7` | Like arg `1`, but walks the function's call tree transitively (capped at 256 functions) so inter-procedural propagation reaches the deeper callees too. |
| Recognize STL library functions | `8` | Identify C++ standard-library functions without symbols, name them and write `<database>.trex.stl.tsv` (plus `<database>.trex.stl.rename.tsv`). |
| Match & rename STL functions (all methods) | `9` | Run all nine STL recognizers, rename every function the fused row or an agreeing per-method row names (never over a non-auto name), write `<database>.trex.stl.tsv` and `<database>.trex.stl.rename.tsv`. |
| STL pipeline: match, rename & reconstruct types | `10` | Match & rename STL functions with all methods, then reconstruct and apply types for every function so the recovered names feed the standard-library layout prior. |
| Probe microcode (diagnostics) | `0` | Prints the decompiler version, the maturity level each request returns and the lvars of one function. In `-A` batch mode `run(0)` keeps this meaning; in the GUI the plugin's own **Edit/Plugins** entry opens the chooser described above instead. |

### Environment variables

| Variable | Effect |
|---|---|
| `TREXIDA_OUTPUT_DIR` | Directory for the `.trex.*` outputs **and** the headless switch: no wait box, no dialogs, and the C-like result is not echoed to the message window. Used by all end-to-end tests. |
| `TREXIDA_INTERPROC` | `0` starts IDA with inter-procedural propagation off. |
| `TREXIDA_PROBE_EA` | Address (any radix, e.g. `0x140001000`) of the function to work on; otherwise the function under the cursor, otherwise — when there is no cursor, i.e. headless — the entry point, otherwise the first function. |
| `TREXIDA_PROBE_NAME` | Name of the function to work on; used when `TREXIDA_PROBE_EA` is unset or does not resolve to a function. |
| `TREXIDA_ROUNDING` | `greedy` selects the upstream-greedy rounding (byte-for-byte the Rust original), anything else the exact weighted-precision cover the port uses by default. |
| `TREXIDA_GLOBAL_CLOSURE` | Any non-empty value other than `0` enables the graph closure: types are propagated across classes that no direct call edge links. |
| `TREXIDA_STL_ID` | STL method selection for arg `8`: comma-separated method names, `all`, or unset for the default set. Ignored by args `9`/`10`, which always enable all nine methods. |
| `TREXIDA_STL_ID_APPLY` | `0` makes arg `8` report-only (no renames); default applies. Ignored by args `9`/`10`, which always rename. |
| `TREXIDA_STL_ID_MODE` | `recognize` (default) or `export-db` (write `<database>.trex.stlref.tsv` from the current names and apply nothing). Args `9`/`10` ignore it. |
| `TREXIDA_STL_ID_MICROCODE` | `0` collects STL features from tier A only (no Hex-Rays microcode pass). |
| `TREXIDA_STL_REF` | Path to the STL reference database (`.tsv`); unset in headless sessions skips bytesig/string/callgraph/similarity. In the GUI, unset prompts with a file dialog. |
| `TREXIDA_STL_SIG` | Path to a FLIRT `.sig` for the STL pass; unset skips FLIRT. In the GUI, unset prompts with a file dialog (optional). |
| `TREXIDA_DISABLE_IDA_FLIRT` | `1` disables IDA's built-in FLIRT signature autoload at plugin init. |
| `TREXIDA_OP` | Not read by the plugin: the test driver `tests/e2e/drive.py` reads it as a comma-separated list of `run()` arguments to execute in one session (e.g. `2` = reconstruct everything and apply the inferred types). |

### Scope and the call-tree walk

"Current function" resolves to `TREXIDA_PROBE_EA`, else the function under the cursor, else — with
no cursor, i.e. headless — the entry point, else the first function. The entry point matters: without
a cursor the old fallback picked whatever function the IDP created first, which on a typical binary
is a CRT leaf with no callees, so a call-tree walk reported a one-function tree.

The walk follows a code reference only when it resolves to the *entry* of a different function, so it
descends through **tail calls** as well as ordinary calls. This is not a micro-optimisation: the CRT
reaches `main` by tail-jumping (`start` ends with a `jmp` to `__scrt_common_main_seh`), so a walk
that only accepted `call` instructions stopped two functions short and never saw `main`. A `jmp`
into the function's own body is a loop or a switch and is correctly ignored.

### Outputs

* `<database>.trex.structural` — the `.structural` format, byte-compatible with upstream.
* `<database>.trex.c` — C-like type declarations with the variable comments the printer emits.
* `<database>.trex.vars.tsv` — one row per variable:
  `func_ea`, `func`, `variable`, `kind` (`arg`/`result`/`local`/`stack`), `width`,
  `ida_base_type` (IDA's own type) and `inferred_type` (the name the C-like output uses, or `-`).
* `<database>.trex.stl.tsv` — STL recognition report: one row per (function, method) candidate plus
  one `fused` row per function (`func_ea`, `func`, `method`, `confidence`, `container`, `member`,
  `element`, `name`, `evidence`, `applied`).
* `<database>.trex.stl.rename.tsv` — rename journal: one row per rename decision (`func_ea`,
  `func`, `name`, `source_method`, `confidence`, `status`).
* `<database>.trex.stlref.tsv` — reference database export (`TREXIDA_STL_ID_MODE=export-db`).

### STL library recognition

The plugin can identify MSVC x64 C++ standard-library functions without symbols from nine
independent recognizers — `flirt`, `bytesig`, `string`, `hexrays`, `layout`, `callgraph`,
`similarity`, `symbol`, `rtti` — which share one feature vector and reference database. The
fusion engine resolves conflicts by priority (`flirt > bytesig > symbol > rtti > string > hexrays >
layout > callgraph > similarity`) and produces one `fused` row per function.

* **Recognize STL library functions** (`8`) uses the configured methods, writes
  `<database>.trex.stl.tsv` (per-method rows plus the fused row; `applied=1` only on named fused
  rows) and renames from the fused row only.
* **Match & rename STL functions (all methods)** (`9`) enables every recognizer and renames
  functions the fused row names, or — when the fused row left the function unnamed — functions
  where the per-method rows agree on a single name. Disagreeing methods are logged and skipped.
  Nothing is renamed over a non-auto name.
* **STL pipeline: match, rename & reconstruct types** (`10`) runs action `9`, clears the cached
  Hex-Rays functions, then reconstructs and applies types for every function.

Both rename actions write `<database>.trex.stl.rename.tsv` (one row per rename decision:
`func_ea`, `func`, `name`, `source_method`, `confidence`, `status`) and report
`rename journal: fused=… methods=… conflicts=… skipped=… failed=…`. Renamed callees reach type
recovery through the normal lift path: the callee name read with `get_func_name` is parsed by
`recognise_stl_callee`, becomes an `StlHint`, feeds the stack-aggregate analysis and the
standard-library layout prior, and surfaces in the applied local types.

### Inter-procedural propagation

Upstream inference is intra-procedural: a `Call*` op is `⊤`, so an argument never constrains the
callee's parameter and a returned value never constrains its caller. `src/analysis/` implements the
extension the paper sketches in §3.3 footnote 9: after structural inference, the types of the
variables linked by a call edge are joined in the program-wide container (the same join the
inference itself uses), and every later phase reads the merged container. Two call sites passing
different struct pointers through one `void*` therefore end up with the precise union of both
behaviours instead of `void*`.

* On by default; `TREXIDA_INTERPROC=0` or the toggle action switches it off.
* The pass runs between inference and the aggregate analysis and reports
  `call site(s) / argument binding(s) / return binding(s) / cross-site join(s)`.
* It lives outside `src/trex/`, so the differential gate still compares the untouched upstream
  path byte for byte.

### Notes on the write-back

`apply` does not hand IDA a C source string. `PrintableCTypes::to_string()` is still emitted
byte-identically as the `.trex.c` export and as the differential oracle, but nothing parses it
any more. Instead:

* `src/plugin/type_plan.cpp` reads the printer's structured `CType` graph together with the
  structural types it was built from and decides, per member: its **byte offset** (exactly what
  the analysis recovered), the **byte extent** it owns, and whether IDA can represent it;
* `src/plugin/ida_types.cpp` installs the result as native local types. Each aggregate is a
  fixed-layout `tinfo_t` built with `create_udt()`, `add_udm()` and `set_named_type(..., NTF_REPLACE)`
  (`ida_struct`/`add_struc` are IDAPython-only shims; the SDK implements them the same way).
  Offsets are therefore exact — the previous text round trip printed them in decimal and re-read
  them with `strtoull(..., 16)`, which misplaced every member at offset ≥ 10;
* a member the analysis could not type (`void`, `code`, `undefinedN`, `int256_t`, a by-value self
  reference, `T[]*` of an undefined aggregate) becomes a real **gap member**: a byte array of
  exactly its recovered width carrying `TAFLD_GAP`, not a fake `unsigned char gap_x[N]` member. A
  member whose width is not known at all is dropped rather than shifting the layout;
* everything else is a real member — `float`, `double`, `bool`, `long double`, `int128_t`, arrays,
  pointers, and nested aggregates by value (created first, so references always resolve);
* a variable is left alone (keeping IDA's own type) when the inferred type carries no information —
  `void`, `undefinedN`, `padding` — instead of storing a type that says nothing. Anything IDA
  cannot express for a variable (an incomplete array, a width it has no type for) becomes an array
  or byte blob of the variable's own width, so it still gets a type;
* types are assigned with `modify_user_lvar_info` and the affected functions are refreshed. The
  message window reports applied/skipped counts, the reasons, and every type that could not be
  installed (`[trexida] type problem: ...`);
* the plan is built from the printer's own names (`PrintableCTypes::named_indices()`), not from the
  container's live indices. Rounding may replace a type with the primitive it rounded to, and a
  child whose only edge was that type's `colocated_struct_fields` is then left live but unreachable
  by the printer, so asking it for that child's name would abort the run;
* every planned member has a real width and every byte of a planned struct is covered by some
  member. A slot wider than the member that occupies it gets a `gap_` member for the remainder
  rather than an implicit hole, so nothing the analysis never observed is silently attributed to a
  neighbour and no member is installed zero-width (IDA drops a zero-width member's place in the
  layout);
* the printer's head member is the aggregate's own type and is as wide as the aggregate, so a
  co-located field that starts inside its width cannot coexist with it. The specific field wins: the
  head is dropped and its bytes become a gap, which is the difference between a plan IDA accepts and
  one it rejects as "overlaps with other members". A member whose type is wider than its slot
  shadows the next one the same way;
* a member that is unrepresentable and has no slot of its own is dropped. Its slot is zero only
  when a neighbour already sits at that offset, so the bytes stay covered and only the marker is
  lost;
* pointer targets keep their shape: `T[N]*` resolves to a pointer to `T[N]`, and a `T[]*` whose
  element is not a known type becomes `void *` rather than a pointer to a one-byte array;
* a variable is located through the key the frontend built for it (`<lvar>@<func>@<ea-hex>`). The
  function name is part of that key and a C++-mangled name contains '@' itself, so the key is split
  from the right (`split_variable_key`) rather than on the second '@'.

`tests/test_type_plan.cpp` covers the planner without a database;
`tests/e2e/test_local_types.py` covers the installed types in IDA, including that no member is
zero-width, that no byte of a trex struct is left uncovered, that an unknown element type is
spelled as a flat byte blob rather than an array of one-byte arrays, and that no installed type or
applied variable refers to an aggregate that is not itself installed.

## Verification

| Gate | Command | Proves |
|---|---|---|
| Core unit tests | `build-icx\trex_unit_tests.exe` | The five inference tests transcribed from upstream `trex/src/tests.rs`, the two C-type/printer tests, the inter-procedural module's behaviour (binding, cross-site aggregation, unresolved indirect calls, driver/plain-pipeline equality), and the native-type planner (decimal offsets, gaps with exact extents, floats kept as real members, union alternatives at 0, flexible arrays last, a member behind a dropped self field keeping its own width). |
| Differential gate | `python scripts\diff_oracle.py` | The port produces **byte-identical** stdout, SSA dump and `.structural` output to the Rust original, and the same node/edge set in the GraphViz dump, for every fixture in `tests/fixtures/lifted`. |
| Lift regression | `python tests\e2e\test_lift.py` | The microcode frontend's IL and variable report match the recorded golden files in `tests/e2e/golden` (re-record with `--update`). This is the only automatable coverage the microcode mapping can have without the full pipeline. |
| End-to-end | `python tests\e2e\run.py` | IDA runs headless over `fixture.exe` (built without debug info): a self-referential struct is inferred, a variable becomes a pointer to it, the report covers the database, and the C-like output carries real definitions. |
| Write-back | `python tests\e2e\test_apply.py` | A second IDA session enumerates the database's user lvar settings and finds the trex-written types. |
| Native local types | `python tests\e2e\test_local_types.py` | A second IDA session opens the type library: the aggregates are there, `field_<decimal>` members sit at their decimal byte offset, members do not overlap, gap members span exactly the bytes they cover, and at least one variable is typed by an aggregate from the library. |
| Inter-procedural | `python tests\e2e\test_interproc.py` | With propagation on, `pass`, `use_a` and `use_b` share one aggregate pointer type; with `TREXIDA_INTERPROC=0` they stay per-function. |
| Plugin archive | `python scripts\package_plugin.py --ida-minor 9.4 --binary build-msvc\trexida.dll --out dist\trexida-1.7.0-ida9.4.zip` | The archive holds `ida-plugin.json` and the binaries at its root, the metadata names the plugin for that IDA minor and pins `idaVersions` to it, `platforms` matches the binaries shipped, and the version matches the plugin's own. |
| Everything | `python scripts\verify_all.py` | All of the above (`--skip-build` reuses the existing `build-icx` binaries). |

The end-to-end drivers need an installed IDA: they use `IDADIR` when set, otherwise the default
path baked into the scripts. Each driver copies the fixture into its own temporary directory
before the run, so a database left open by an interactive IDA session cannot block the suite. The fixtures are compiled with no debug information on purpose — IDA
must see no types at all (`cl /O2 /GS-` for `fixture.c`, `/Od` for `interproc.c` so the calls
survive inlining).

`.github/workflows/ida-plugin.yml` runs the IDA-free half of this on every push. It discovers the
newest public SDK tag per minor (9.2 upward), builds the plugin on **Windows, Linux and macOS**
for each of them (Ninja + MSVC / GCC / AppleClang; the macOS leg produces an arm64-only `trexida.dylib`.dylib`), runs the unit tests on every platform, and checks the produced binary per
platform — `dumpbin` on Windows (x64 image, imports `ida.dll`, no dynamic CRT/Python/Qt
dependency), `readelf`/`nm` on Linux and `lipo`/`otool`/`nm` on macOS, each asserting that the
plugin exports `PLUGIN`. A `package` job then assembles one fat archive per IDA minor from the
three binaries and uploads it; the release job attaches those archives on a tag. The GitHub
runners have no IDA and no license, so the IDA-driven stages stay local — the workflow says so
explicitly rather than faking them.

* Every SDK minor in the matrix is a hard gate on every platform — the older minors are not
  advisory rows, so a plugin that claims to build from `v9.2` upward cannot silently stop doing
  so, and a failure names the exact SDK ref and platform it happened on. `workflow_dispatch` takes
  an explicit `sdk_refs` override for trying an unreleased or older ref; a ref that names no IDA
  minor (a branch or a SHA) still builds, but it is not packaged, because the archive needs the
  minor for its plugin name and `idaVersions`.
* The `package` job fails if a platform leg did not produce its binary, so a release can never
  advertise a platform the archive does not carry.
* `-DIDA_INSTALL_DIR=""` is passed on purpose: the post-build deploy step must not trigger on a
  runner, even if `IDADIR` happens to be defined there.

## Fidelity to upstream

The port keeps upstream's structure and semantics module by module (`include/trex/*.hpp` ↔
`third_party/trex/trex/src/*.rs`), and the differential gate is the contract that keeps them
together. The deliberate differences:

| Difference | Why |
|---|---|
| IDA microcode frontend instead of the Ghidra lifter | The point of the port. The IL is upstream's (`include/trex/il.hpp`). |
| Inter-procedural propagation in `src/analysis/` | Extension described in the paper's §3.3 footnote 9; kept out of `src/trex/` and out of `trex_port_cli`. |
| `InferenceConfig` can be re-initialised | Upstream asserts the global is initialised once from the command line; the plugin runs inference repeatedly inside one IDA process. |
| The GraphViz dump's labels/escaping are rendered minimally | The differential gate compares what the file encodes (nodes, labelled edges, shapes) instead of the Rust `dot` crate's formatting; the SSA dump remains byte-compared. |
| The write-back installs native types instead of repairing C text | IDA cannot store `void` members, unsized arrays or unknown-width types, and re-parsing the printed C lost the offsets (see [Notes on the write-back](#notes-on-the-write-back)). |
| `round_up_to_c_types` keeps a type's identity when a rewrite replaces it | The `undefined-N`→integer and signed/unsigned rewrites substitute a bare primitive's structural type. Upstream drops everything the primitive does not carry — `pointer_to`, `colocated_struct_fields`, `observed_array`, the IL-constant marker — so an aggregate whose capabilities one primitive happens to satisfy is flattened to a scalar and its fields are lost. The port re-attaches them, which keeps those members in the `.trex.c` and in the type library. The gate's corpus does not reach this shape, so the pinned comparisons stay byte-identical. |

## Attribution

TRex is by Jay Bosamiya (Microsoft Research), Maverick Woo and Bryan Parno (Carnegie Mellon
University), BSD 3-Clause licensed (`third_party/trex/LICENSE`); the upstream tree is vendored
under `third_party/trex/` at the commit recorded by the submodule gitlink (`git submodule status`) and is used both as
the reference implementation and as the oracle of the differential gate. See also
[the artifact repository](https://github.com/secure-foundations/trex-usenix25).

```bibtex
@inproceedings{trex,
  author    = {Bosamiya, Jay and Woo, Maverick and Parno, Bryan},
  booktitle = {Proceedings of the USENIX Security Symposium},
  month     = {August},
  title     = {{TRex}: Practical Type Reconstruction for Binary Code},
  year      = {2025}
}
```

## License

MIT — see [LICENSE](LICENSE). That covers what this project adds: the plugin
(`src/plugin/`, `src/frontends/`, `src/analysis/`), the tools, the tests and the scripts.

Not covered by it, because the material is upstream's:

* The reconstruction engine (`include/trex/`, `src/trex/`) is a C++ port of TRex, and the vendored
  Rust tree under `third_party/trex/` is TRex itself. Both stay under TRex's BSD 3-Clause terms
  (Copyright © 2021–2025 Jay Bosamiya); the copyright notice and license text are retained in
  `third_party/trex/LICENSE`, as that license requires.
* The IDA SDK is not distributed here — the build reads it from `IDASDK`/`IDA_SDK_DIR`, and using
  it is subject to your own agreement with Hex-Rays.
