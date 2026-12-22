"""STL function-recognition benchmark driver.

Steps (per invocation):
  1. build the generated corpora (unless --no-build)
  2. build the reference DB from the reference exes with their PDBs (plugin export-db mode)
  3. build the FLIRT signature from the reference objects with FLAIR's pcf/sigmake
  4. per eval binary:
       a. ground-truth export with PDB (TREXIDA_STL_ID_MODE=export-db)
       b. analysis session without PDB (TREXIDA_STL_ID=all, TREXIDA_STL_REF/SIG, apply=0)
       c. rename-all session TREXIDA_OP=9 (journal, all methods, apply on)
       d. downstream session TREXIDA_OP=10 and baseline TREXIDA_OP=2
  5. run score.py to write results/summary.md and results/summary.json

Flags: --no-build, --variants, --methods, --skip-rename, --skip-downstream.
"""

import argparse
import glob
import json
import os
import sys
import time

from stl_bench_common import (
    BUILD,
    DRIVE,
    FLAIR,
    GEN,
    HERE,
    IDA,
    IDAT,
    PROBE_VARIANTS,
    REF_NAMES,
    REPO,
    RESULTS,
    STACKAGG_BUILD,
    STL_PROBE,
    log,
    run_cmd,
)
from stl_bench_flirt import build_flirt_sig
from stl_bench_ida import count_stl_prior, run_ida, summarize_rename
from stl_bench_reference import build_reference_db


def build():
    gen_script = os.path.join(HERE, "gen_corpus.py")
    res = run_cmd([sys.executable, gen_script], cwd=HERE, timeout=120)
    sys.stdout.write(res.stdout)
    if res.returncode != 0:
        sys.stderr.write(res.stderr)
        sys.exit("corpus generation failed")
    bat = os.path.join(HERE, "build.bat")
    res = run_cmd(["cmd", "/c", bat], cwd=HERE, timeout=1800)
    sys.stdout.write(res.stdout[-4000:])
    if res.returncode != 0:
        sys.stderr.write(res.stderr[-4000:])
        sys.exit("build.bat failed")
    log("build done")


def eval_binaries():
    entries = []
    for name in ("eval_od", "eval_o2"):
        path = os.path.join(BUILD, name + ".exe")
        if os.path.exists(path):
            entries.append({"name": name, "path": path})
        else:
            entries.append({"name": name, "skipped": "binary not built"})
    icx = os.path.join(BUILD, "eval_icx.exe")
    if os.path.exists(icx):
        entries.append({"name": "eval_icx", "path": icx})
    else:
        entries.append({"name": "eval_icx", "skipped": "icx-cl unavailable"})
    for variant in PROBE_VARIANTS:
        path = os.path.join(STL_PROBE, variant + ".exe")
        if os.path.exists(path):
            entries.append({"name": "probe_" + variant, "path": path})
    for path in sorted(glob.glob(os.path.join(STACKAGG_BUILD, "stl_*_od.exe"))):
        entries.append({"name": os.path.splitext(os.path.basename(path))[0], "path": path})
    return entries


def process_eval(entry, ref_path, sig_path, methods_spec, skip_downstream, reuse_gt=False,
                 skip_rename=False):
    name = entry["name"]
    binary = entry["path"]
    stem = os.path.splitext(os.path.basename(binary))[0]
    root = os.path.join(RESULTS, "eval", name)
    rec = {"name": name, "binary": binary, "stem": stem}
    if not os.path.exists(binary):
        rec["error"] = "binary missing: " + binary
        return rec

    gt_dir = os.path.join(root, "gt")
    gt_path = os.path.join(gt_dir, stem + ".trex.stlref.tsv")
    if reuse_gt and os.path.exists(gt_path):
        log("%s: ground truth reused (%s)" % (name, gt_path))
    else:
        env = {
            "TREXIDA_OUTPUT_DIR": gt_dir,
            "TREXIDA_OP": "8",
            "TREXIDA_STL_ID_MODE": "export-db",
        }
        log("%s: ground truth (with PDB)" % name)
        log_path, _ = run_ida(binary, gt_dir, stem, env, True, stem + ".gt.log")
        if not os.path.exists(gt_path):
            rec["error"] = "ground-truth export failed (log %s)" % log_path
            return rec
    rec["gt"] = gt_path

    pred_dir = os.path.join(root, "pred")
    env = {
        "TREXIDA_OUTPUT_DIR": pred_dir,
        "TREXIDA_OP": "8",
        "TREXIDA_STL_ID": methods_spec,
        "TREXIDA_STL_REF": ref_path,
        "TREXIDA_STL_ID_APPLY": "0",
    }
    if sig_path:
        env["TREXIDA_STL_SIG"] = sig_path
    log("%s: analysis (stripped, %s)" % (name, methods_spec))
    log_path, _ = run_ida(binary, pred_dir, stem, env, False, stem + ".pred.log")
    pred_path = os.path.join(pred_dir, stem + ".trex.stl.tsv")
    if not os.path.exists(pred_path):
        rec["error"] = "analysis run failed (log %s)" % log_path
        return rec
    rec["pred"] = pred_path
    rec["pred_log"] = log_path

    if not skip_rename:
        rename_dir = os.path.join(root, "rename")
        env = {
            "TREXIDA_OUTPUT_DIR": rename_dir,
            "TREXIDA_OP": "9",
            "TREXIDA_STL_REF": ref_path,
        }
        if sig_path:
            env["TREXIDA_STL_SIG"] = sig_path
        log("%s: rename-all (TREXIDA_OP=9)" % name)
        log_path, _ = run_ida(binary, rename_dir, stem, env, False, stem + ".rename.log")
        journal = os.path.join(rename_dir, stem + ".trex.stl.rename.tsv")
        rec["rename_journal"] = journal
        rec["rename"] = summarize_rename(journal)

    if skip_downstream:
        return rec

    run_dir = os.path.join(root, "run")
    env = {
        "TREXIDA_OUTPUT_DIR": run_dir,
        "TREXIDA_OP": "10",
        "TREXIDA_STL_REF": ref_path,
    }
    if sig_path:
        env["TREXIDA_STL_SIG"] = sig_path
    log("%s: downstream (TREXIDA_OP=10)" % name)
    log_path, _ = run_ida(binary, run_dir, stem, env, False, stem + ".run.log")
    rec["run_log"] = log_path
    run_stack = os.path.join(run_dir, stem + ".trex.stack.tsv")
    rec["stl_prior_with"] = count_stl_prior(run_stack)

    base_dir = os.path.join(root, "base")
    env = {"TREXIDA_OUTPUT_DIR": base_dir, "TREXIDA_OP": "2"}
    log("%s: baseline (TREXIDA_OP=2)" % name)
    log_path, _ = run_ida(binary, base_dir, stem, env, False, stem + ".base.log")
    base_stack = os.path.join(base_dir, stem + ".trex.stack.tsv")
    rec["stl_prior_base"] = count_stl_prior(base_stack)
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-build", action="store_true",
                    help="reuse the generated corpora in gen/build/")
    ap.add_argument("--variants", nargs="*", default=None,
                    help="only evaluate matching binary names")
    ap.add_argument("--methods", default="all",
                    help="TREXIDA_STL_ID method list for the analysis session (default all)")
    ap.add_argument("--skip-rename", action="store_true",
                    help="skip the TREXIDA_OP=9 rename-all session")
    ap.add_argument("--skip-downstream", action="store_true",
                    help="skip the TREXIDA_OP=10 / 2 downstream sessions")
    ap.add_argument("--reuse-ref", action="store_true",
                    help="reuse results/ref.stlref.tsv instead of re-exporting the reference DB")
    ap.add_argument("--reuse-gt", action="store_true",
                    help="reuse existing per-binary ground-truth exports")
    args = ap.parse_args()

    if not os.path.exists(IDAT):
        sys.exit("idat.exe not found under IDADIR=%s" % IDA)

    if not args.no_build:
        build()
    os.makedirs(RESULTS, exist_ok=True)

    started = time.time()
    if args.reuse_ref and os.path.exists(os.path.join(RESULTS, "ref.stlref.tsv")):
        ref_path = os.path.join(RESULTS, "ref.stlref.tsv")
        with open(ref_path, "r", encoding="utf-8", errors="replace") as handle:
            ref_rows = max(0, sum(1 for _ in handle) - 1)
        log("reference DB reused: %d row(s) -> %s" % (ref_rows, ref_path))
    else:
        ref_path, ref_rows = build_reference_db()
    sig_path = build_flirt_sig()

    entries = eval_binaries()
    if args.variants:
        wanted = list(args.variants)
        filtered = []
        for entry in entries:
            if any(w == entry["name"] or w in entry["name"] for w in wanted):
                filtered.append(entry)
        entries = filtered
        if not entries:
            sys.exit("no eval binary matches --variants %s" % " ".join(wanted))

    records = []
    for entry in entries:
        if "skipped" in entry:
            log("%s: skipped (%s)" % (entry["name"], entry["skipped"]))
            records.append(dict(entry))
            continue
        rec = process_eval(entry, ref_path, sig_path, args.methods, args.skip_downstream,
                           args.reuse_gt, args.skip_rename)
        if "error" in rec:
            log("%s: %s" % (entry["name"], rec["error"]))
        else:
            rename = rec.get("rename") or {}
            log("%s: done (stl_prior with=%s base=%s; rename fused=%s methods=%s conflicts=%s "
                "skipped=%s failed=%s)"
                % (entry["name"], rec.get("stl_prior_with"), rec.get("stl_prior_base"),
                   rename.get("applied_fused", 0), rename.get("applied_methods", 0),
                   rename.get("conflicts", 0), rename.get("skipped", 0),
                   rename.get("failed", 0)))
        records.append(rec)

    meta = {
        "created": time.strftime("%Y-%m-%d %H:%M:%S"),
        "elapsed_seconds": round(time.time() - started, 1),
        "reference_db": ref_path,
        "reference_rows": ref_rows,
        "flirt_sig": sig_path,
        "methods": args.methods,
        "skip_rename": bool(args.skip_rename),
        "skip_downstream": bool(args.skip_downstream),
        "eval": records,
    }
    meta_path = os.path.join(RESULTS, "run.json")
    with open(meta_path, "w", encoding="utf-8") as handle:
        json.dump(meta, handle, indent=2)
    log("wrote %s (%.1fs)" % (meta_path, time.time() - started))

    score_script = os.path.join(HERE, "score.py")
    res = run_cmd([sys.executable, score_script], cwd=HERE, timeout=600)
    sys.stdout.write(res.stdout)
    if res.returncode != 0:
        sys.stderr.write(res.stderr)
        sys.exit("scoring failed")


if __name__ == "__main__":
    main()
