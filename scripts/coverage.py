"""Build, run and report source-based coverage for the IDA-free unit tests.

    python scripts/coverage.py [--min 80] [--build-dir build-cov] [--skip-configure]
                               [--skip-build] [--show src/trex/log.cpp]

Configures a coverage build with icx-cl (-fprofile-instr-generate -fcoverage-mapping),
runs trex_unit_tests, merges the profile with llvm-profdata and reports line coverage
with llvm-cov over the sources linked into the test binary:

    src/trex/*.cpp   src/analysis/*.cpp   src/frontends/lifted/*.cpp   src/plugin/type_plan.cpp

googletest/googlemock, _deps and tests/ are outside the denominator. Exits 1 below --min.
"""
import argparse, json, os, shutil, subprocess, sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ONEDAPI_BIN = r"D:\Intel\oneAPI\compiler\2026.1\bin\compiler"
DENOMINATOR = ("src/trex/", "src/analysis/", "src/frontends/lifted/", "src/plugin/type_plan.cpp")
IGNORED = r"(googletest|googlemock|_deps|[\\/]tests[\\/])"

def tool(name, env_key):
    override = os.environ.get(env_key)
    if override:
        return override
    found = shutil.which(name)
    if found:
        return found
    candidate = os.path.join(ONEDAPI_BIN, name + (".exe" if os.name == "nt" else ""))
    if os.path.exists(candidate):
        return candidate
    sys.exit("coverage: cannot find %s (set %s)" % (name, env_key))

def run(cmd, **kw):
    print("$ " + " ".join(cmd))
    sys.stdout.flush()
    return subprocess.run(cmd, check=True, **kw)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--min", type=float, default=80.0)
    ap.add_argument("--build-dir", default="build-cov")
    ap.add_argument("--skip-configure", action="store_true")
    ap.add_argument("--skip-build", action="store_true")
    ap.add_argument("--show", help="print llvm-cov show for one source file and exit")
    args = ap.parse_args()

    build = os.path.join(REPO, args.build_dir)
    exe = os.path.join(build, "trex_unit_tests.exe" if os.name == "nt" else "trex_unit_tests")
    profraw = os.path.join(build, "trex_unit_tests.profraw")
    profdata = os.path.join(build, "trex_unit_tests.profdata")
    cov = tool("llvm-cov", "LLVM_COV")
    profdata_tool = tool("llvm-profdata", "LLVM_PROFDATA")

    if args.show:
        run([cov, "show", exe, "-instr-profile=" + profdata, "-show-line-counts",
             "-ignore-filename-regex=" + IGNORED, args.show])
        return 0

    if not args.skip_configure:
        run(["cmake", "-S", REPO, "-B", build, "-G", "Ninja",
             "-DCMAKE_CXX_COMPILER=icx-cl", "-DCMAKE_BUILD_TYPE=RelWithDebInfo",
             "-DTREX_COVERAGE=ON", "-DTREX_BUILD_TESTS=ON"], cwd=REPO)
    if not args.skip_build:
        run(["cmake", "--build", build, "--target", "trex_unit_tests"], cwd=REPO)

    if os.path.exists(profraw):
        os.remove(profraw)
    env = dict(os.environ, LLVM_PROFILE_FILE=profraw)
    r = subprocess.run([exe], cwd=build, env=env)
    if r.returncode != 0:
        sys.exit("coverage: trex_unit_tests failed (%d)" % r.returncode)

    run([profdata_tool, "merge", "-sparse", profraw, "-o", profdata])
    out = subprocess.run([cov, "export", exe, "-instr-profile=" + profdata,
                          "-ignore-filename-regex=" + IGNORED],
                         check=True, capture_output=True, text=True).stdout
    rows = []
    for f in json.loads(out)["data"][0]["files"]:
        name = f["filename"].replace("\\", "/")
        i = name.lower().find("src/")
        if i < 0:
            continue
        rel = name[i:]
        if not rel.startswith(DENOMINATOR):
            continue
        lines = f["summary"]["lines"]
        rows.append((rel, lines["count"], lines["covered"]))

    rows.sort(key=lambda row: row[1] - row[2], reverse=True)
    total = sum(r[1] for r in rows)
    covered = sum(r[2] for r in rows)
    print("%-52s %8s %8s %8s" % ("file", "lines", "covered", "uncovered"))
    for rel, count, cov_lines in rows:
        print("%-52s %8d %8d %8d" % (rel, count, cov_lines, count - cov_lines))
    pct = 100.0 * covered / total if total else 0.0
    print("TOTAL %d/%d lines = %.2f%% (gate %.2f%%)" % (covered, total, pct, args.min))
    with open(os.path.join(build, "coverage.json"), "w", encoding="utf-8") as handle:
        json.dump({"total": total, "covered": covered, "percent": pct,
                   "files": [{"file": r[0], "lines": r[1], "covered": r[2]} for r in rows]},
                  handle, indent=2)
    return 0 if pct >= args.min else 1

if __name__ == "__main__":
    sys.exit(main())
