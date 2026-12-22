"""IDA invocation and downstream stack-report helpers for the STL benchmark."""

import csv
import os

from stl_bench_common import DRIVE, IDAT, run_cmd


def run_ida(binary, out_dir, stem, env_extra, pdb_on, log_name):
    os.makedirs(out_dir, exist_ok=True)
    for suffix in (".i64", ".idb", ".id0", ".id1", ".id2", ".id3", ".nam", ".til"):
        stale = os.path.join(out_dir, stem + suffix)
        if os.path.exists(stale):
            os.remove(stale)
    env = dict(os.environ)
    env.update(env_extra)
    log_path = os.path.join(out_dir, log_name)
    cmd = [IDAT, "-A", "-L" + log_path]
    if not pdb_on:
        cmd.append("-Opdb:off")
    cmd += ["-S" + DRIVE, "-o" + os.path.join(out_dir, stem + ".i64"), binary]
    result = run_cmd(cmd, cwd=out_dir, env=env)
    return log_path, result


def count_stl_prior(path):
    count = 0
    if not os.path.exists(path):
        return count
    with open(path, "r", encoding="utf-8", errors="replace", newline="") as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            if row.get("stl_prior") == "1":
                count += 1
    return count

def summarize_rename(path):
    summary = {
        "applied_fused": 0,
        "applied_methods": 0,
        "conflicts": 0,
        "skipped": 0,
        "failed": 0,
        "by_method": {},
    }
    if not path or not os.path.exists(path):
        return summary
    with open(path, "r", encoding="utf-8", errors="replace", newline="") as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            status = row.get("status", "")
            if status in ("applied", "applied-sanitised"):
                source = row.get("source_method", "")
                if source == "fused":
                    summary["applied_fused"] += 1
                else:
                    summary["applied_methods"] += 1
                summary["by_method"][source] = summary["by_method"].get(source, 0) + 1
            elif status == "skipped-conflict":
                summary["conflicts"] += 1
            elif status in ("skipped-not-applied", "skipped-non-auto", "skipped-disabled"):
                summary["skipped"] += 1
            elif status == "failed":
                summary["failed"] += 1
    return summary
