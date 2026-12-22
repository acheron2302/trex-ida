"""Reference DB export and merge for the STL identification benchmark."""

import os
import sys

from stl_bench_common import BUILD, REF_NAMES, RESULTS, log
from stl_bench_ida import run_ida


def build_reference_db():
    os.makedirs(os.path.join(RESULTS, "ref"), exist_ok=True)
    files = []
    for name in REF_NAMES:
        exe = os.path.join(BUILD, name + ".exe")
        if not os.path.exists(exe):
            sys.exit("reference binary missing: %s (run without --no-build)" % exe)
        out_dir = os.path.join(RESULTS, "ref", name)
        env = {
            "TREXIDA_OUTPUT_DIR": out_dir,
            "TREXIDA_OP": "8",
            "TREXIDA_STL_ID_MODE": "export-db",
        }
        log("reference %s: exporting" % name)
        log_path, _ = run_ida(exe, out_dir, name, env, True, name + ".ida.log")
        db = os.path.join(out_dir, name + ".trex.stlref.tsv")
        if not os.path.exists(db):
            tail = ""
            if os.path.exists(log_path):
                tail = open(log_path, errors="replace").read()[-2000:]
            sys.exit("reference export failed for %s (log %s)\n%s" % (name, log_path, tail))
        files.append(db)

    header = None
    rows = []
    seen = set()
    for path in files:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            lines = [line.rstrip("\n") for line in handle if line.strip()]
        if not lines:
            continue
        start = 0
        if lines[0].startswith("ea\tname"):
            if header is None:
                header = lines[0]
            start = 1
        for line in lines[start:]:
            cols = line.split("\t")
            if len(cols) != 25:
                continue
            key = (cols[1], cols[5], cols[24])
            if key in seen:
                continue
            seen.add(key)
            rows.append(line)

    out_path = os.path.join(RESULTS, "ref.stlref.tsv")
    with open(out_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write((header or "") + "\n")
        for line in rows:
            handle.write(line + "\n")
    log("reference DB: %d row(s) -> %s" % (len(rows), out_path))
    return out_path, len(rows)
