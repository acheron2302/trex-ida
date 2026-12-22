"""Score STL identification predictions against PDB ground truth.

Reads results/run.json (written by run.py), joins the prediction report and the ground-truth
export by EA, and writes results/summary.md and results/summary.json.

Metrics per method and for `fused`:
  named                - rows carrying a name
  false_names          - named rows whose ground truth is not an STL function (must be 0)
  wrong_names          - named rows with an STL ground truth that are not exactly correct
  wrong_member         - named rows with an STL ground truth whose member is wrong
  wrong_container      - named rows with an STL ground truth whose container is wrong
  container_precision  - correct container / rows predicting a container
  member_precision     - correct member / named rows
  element_precision    - correct element / named rows predicting an element
  coverage             - correctly named (container+member) / GT STL functions in the analysis DB
  gt_missing           - GT STL functions the stripped session never created
  seconds              - wall-clock reported by the plugin per method (parsed from the log)
"""

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(HERE, "results")

METHODS = ["flirt", "bytesig", "string", "hexrays", "layout", "callgraph", "similarity",
           "symbol", "rtti", "fused"]

SECONDS_RE = re.compile(
    r"stl_id\s+(\S+)\s+named=(\d+)\s+container=(\d+)\s+unavailable=(\d+)\s+seconds=([0-9.]+)")


def unescape(text):
    out = []
    i = 0
    while i < len(text):
        c = text[i]
        if c == "\\" and i + 1 < len(text) and text[i + 1] in "|trn":
            n = text[i + 1]
            out.append({"|": "|", "t": "\t", "r": "\r", "n": "\n"}[n])
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def parse_gt(path):
    gt = {}
    if not path or not os.path.exists(path):
        return gt
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        header = handle.readline().rstrip("\n").split("\t")
        index = {name: i for i, name in enumerate(header)}
        for line in handle:
            line = line.rstrip("\n")
            if not line:
                continue
            cols = line.split("\t")
            if len(cols) < len(header):
                continue
            try:
                ea = int(cols[index["ea"]], 16)
            except (KeyError, ValueError):
                continue
            gt[ea] = {
                "name": unescape(cols[index.get("name", 1)]),
                "stl": cols[index.get("gt_stl", 10)] == "1",
                "container": unescape(cols[index.get("gt_container", 11)]),
                "member": unescape(cols[index.get("gt_member", 12)]),
                "element": unescape(cols[index.get("gt_element", 13)]),
            }
    return gt


def parse_pred(path):
    rows = []
    analysis_eas = set()
    if not path or not os.path.exists(path):
        return rows, analysis_eas
    with open(path, "r", encoding="utf-8", errors="replace", newline="") as handle:
        header = handle.readline().rstrip("\n").split("\t")
        index = {name: i for i, name in enumerate(header)}
        for line in handle:
            line = line.rstrip("\n")
            if not line:
                continue
            cols = line.split("\t")
            if len(cols) < len(header):
                continue
            try:
                ea = int(cols[index["func_ea"]], 16)
            except (KeyError, ValueError):
                continue
            analysis_eas.add(ea)
            rows.append({
                "ea": ea,
                "func": cols[index.get("func", 1)],
                "method": cols[index.get("method", 2)],
                "confidence": cols[index.get("confidence", 3)],
                "container": cols[index.get("container", 4)],
                "member": cols[index.get("member", 5)],
                "element": cols[index.get("element", 6)],
                "name": cols[index.get("name", 7)],
                "evidence": cols[index.get("evidence", 8)],
                "applied": cols[index.get("applied", 9)],
            })
    return rows, analysis_eas


def parse_seconds(log_path):
    seconds = {}
    if not log_path or not os.path.exists(log_path):
        return seconds
    with open(log_path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            match = SECONDS_RE.search(line)
            if match:
                seconds[match.group(1)] = float(match.group(5))
    return seconds


def method_metrics(rows, gt, gt_stl_present):
    named = [r for r in rows if r["name"]]
    container_rows = [r for r in rows if r["container"]]
    false_names = 0
    correct_container = 0
    correct_member = 0
    correct_element = 0
    with_element = 0
    correctly_named = 0
    wrong_names = 0
    wrong_member = 0
    wrong_container = 0

    for r in container_rows:
        g = gt.get(r["ea"])
        if g and g["stl"] and r["container"] == g["container"]:
            correct_container += 1
    for r in named:
        g = gt.get(r["ea"])
        if not g or not g["stl"]:
            false_names += 1
            continue
        container_ok = r["container"] == g["container"]
        member_ok = r["member"] == g["member"]
        if container_ok and member_ok:
            correctly_named += 1
        else:
            wrong_names += 1
        if not member_ok:
            wrong_member += 1
        if not container_ok:
            wrong_container += 1
        if member_ok:
            correct_member += 1
        if r["element"]:
            with_element += 1
            if r["element"] == g["element"]:
                correct_element += 1

    return {
        "rows": len(rows),
        "named": len(named),
        "false_names": false_names,
        "wrong_names": wrong_names,
        "wrong_member": wrong_member,
        "wrong_container": wrong_container,
        "container_predictions": len(container_rows),
        "container_correct": correct_container,
        "container_precision": (correct_container / len(container_rows))
                               if container_rows else 1.0,
        "member_correct": correct_member,
        "member_precision": (correct_member / len(named)) if named else 1.0,
        "element_correct": correct_element,
        "element_predictions": with_element,
        "element_precision": (correct_element / with_element) if with_element else 1.0,
        "coverage": (correctly_named / len(gt_stl_present)) if gt_stl_present else 0.0,
        "correctly_named": correctly_named,
    }


def score_eval(rec):
    gt = parse_gt(rec.get("gt"))
    rows, analysis_eas = parse_pred(rec.get("pred"))
    gt_stl_present = [ea for ea, g in gt.items() if g["stl"] and ea in analysis_eas]
    gt_missing = sum(1 for ea, g in gt.items() if g["stl"] and ea not in analysis_eas)

    by_method = {m: [] for m in METHODS}
    for row in rows:
        by_method.setdefault(row["method"], []).append(row)
    seconds = parse_seconds(rec.get("pred_log"))

    result = {
        "name": rec["name"],
        "functions_in_analysis": len(analysis_eas),
        "gt_functions": len(gt),
        "gt_stl_present": len(gt_stl_present),
        "gt_missing": gt_missing,
        "methods": {},
    }
    for method in METHODS:
        metrics = method_metrics(by_method.get(method, []), gt, gt_stl_present)
        metrics["seconds"] = seconds.get(method)
        result["methods"][method] = metrics
    return result


def aggregate(per_eval):
    agg = {}
    completed = [e for e in per_eval if "methods" in e]
    for method in METHODS:
        entries = [e["methods"][method] for e in completed]
        named = sum(m["named"] for m in entries)
        rows_pred = sum(m["rows"] for m in entries)
        container_pred = sum(m["container_predictions"] for m in entries)
        false_names = sum(m["false_names"] for m in entries)
        wrong_names = sum(m["wrong_names"] for m in entries)
        wrong_member = sum(m["wrong_member"] for m in entries)
        wrong_container = sum(m["wrong_container"] for m in entries)
        correct_named = sum(m["correctly_named"] for m in entries)
        gt_stl = sum(e["gt_stl_present"] for e in completed)
        min_container = min([m["container_precision"] for m in entries], default=1.0)
        min_member = min([m["member_precision"] for m in entries], default=1.0)
        min_element = min([m["element_precision"] for m in entries], default=1.0)
        emits_names = named > 0
        produced = rows_pred > 0
        if not produced:
            qualifies = False
        elif false_names != 0:
            qualifies = False
        elif emits_names:
            qualifies = min_member >= 0.90
        else:
            qualifies = container_pred > 0 and min_container >= 0.90
        agg[method] = {
            "rows": rows_pred,
            "named": named,
            "false_names": false_names,
            "wrong_names": wrong_names,
            "wrong_member": wrong_member,
            "wrong_container": wrong_container,
            "container_predictions": container_pred,
            "min_container_precision": min_container,
            "min_member_precision": min_member,
            "min_element_precision": min_element,
            "coverage": (correct_named / gt_stl) if gt_stl else 0.0,
            "correctly_named": correct_named,
            "gt_stl_present": gt_stl,
            "seconds": sum((m["seconds"] or 0.0) for m in entries) if entries else 0.0,
            "emits_names": emits_names,
            "qualifies": qualifies,
        }
    return agg


def rename_summary(meta):
    per_binary = []
    totals = {
        "applied_fused": 0,
        "applied_methods": 0,
        "conflicts": 0,
        "skipped": 0,
        "failed": 0,
        "by_method": {},
    }
    for rec in meta.get("eval", []):
        if "skipped" in rec or "error" in rec:
            continue
        rename = rec.get("rename") or {}
        entry = {
            "name": rec.get("name", ""),
            "applied_fused": rename.get("applied_fused", 0),
            "applied_methods": rename.get("applied_methods", 0),
            "conflicts": rename.get("conflicts", 0),
            "skipped": rename.get("skipped", 0),
            "failed": rename.get("failed", 0),
            "by_method": rename.get("by_method", {}),
        }
        per_binary.append(entry)
        for key in ("applied_fused", "applied_methods", "conflicts", "skipped", "failed"):
            totals[key] += entry[key]
        for method, count in entry["by_method"].items():
            totals["by_method"][method] = totals["by_method"].get(method, 0) + count
    return {"per_binary": per_binary, "totals": totals}


def fmt(value):
    if value is None:
        return "-"
    if isinstance(value, float):
        return "%.3f" % value
    return str(value)


def main():
    run_json = os.path.join(RESULTS, "run.json")
    if not os.path.exists(run_json):
        sys.exit("missing %s; run run.py first" % run_json)
    with open(run_json, "r", encoding="utf-8") as handle:
        meta = json.load(handle)

    per_eval = []
    skipped = []
    for rec in meta.get("eval", []):
        if "skipped" in rec:
            skipped.append(rec)
            continue
        if "error" in rec:
            skipped.append({"name": rec["name"], "skipped": rec["error"]})
            continue
        per_eval.append(score_eval(rec))
    agg = aggregate(per_eval)
    rename = rename_summary(meta)

    lines = []
    lines.append("# STL function recognition benchmark")
    lines.append("")
    lines.append("- created: %s (%.1fs)" % (meta.get("created", ""),
                                             meta.get("elapsed_seconds", 0.0)))
    lines.append("- reference DB: %d row(s) (`%s`)"
                 % (meta.get("reference_rows", 0), meta.get("reference_db", "")))
    lines.append("- FLIRT signature: `%s`" % (meta.get("flirt_sig") or "unavailable"))
    lines.append("- methods: `%s`" % meta.get("methods", "all"))
    lines.append("- eval binaries scored: %d" % len(per_eval))
    lines.append("")

    lines.append("## Aggregate (every eval binary)")
    lines.append("")
    lines.append("| method | named | false_names | wrong_member | wrong_container | "
                 "min container prec | min member prec | min element prec | coverage | seconds | "
                 "qualifies |")
    lines.append("|---|---|---|---|---|---|---|---|---|---|---|")
    for method in METHODS:
        a = agg[method]
        lines.append("| %s | %d | %d | %d | %d | %s | %s | %s | %s | %.2f | %s |"
                     % (method, a["named"], a["false_names"], a["wrong_member"],
                        a["wrong_container"], fmt(a["min_container_precision"]),
                        fmt(a["min_member_precision"]), fmt(a["min_element_precision"]),
                        fmt(a["coverage"]), a["seconds"],
                        "yes" if a["qualifies"] else "no"))
    lines.append("")

    lines.append("## Per-binary detail")
    for e in per_eval:
        lines.append("")
        lines.append("### %s" % e["name"])
        lines.append("")
        lines.append("functions in analysis DB: %d, GT functions: %d, GT STL present: %d, "
                     "gt_missing: %d"
                     % (e["functions_in_analysis"], e["gt_functions"],
                        e["gt_stl_present"], e["gt_missing"]))
        lines.append("")
        lines.append("| method | named | false_names | wrong_member | wrong_container | "
                     "container prec | member prec | element prec | coverage | seconds |")
        lines.append("|---|---|---|---|---|---|---|---|---|---|")
        for method in METHODS:
            m = e["methods"][method]
            lines.append("| %s | %d | %d | %d | %d | %s | %s | %s | %s | %s |"
                         % (method, m["named"], m["false_names"], m["wrong_member"],
                            m["wrong_container"], fmt(m["container_precision"]),
                            fmt(m["member_precision"]), fmt(m["element_precision"]),
                            fmt(m["coverage"]), fmt(m["seconds"])))
    lines.append("")

    if not meta.get("skip_rename", False):
        lines.append("## Rename (op 9/10)")
        lines.append("")
        lines.append("| binary | applied (fused) | applied (methods) | conflicts | skipped | "
                     "failed |")
        lines.append("|---|---|---|---|---|---|")
        for entry in rename["per_binary"]:
            lines.append("| %s | %d | %d | %d | %d | %d |"
                         % (entry["name"], entry["applied_fused"], entry["applied_methods"],
                            entry["conflicts"], entry["skipped"], entry["failed"]))
        lines.append("")
        lines.append("| source_method | applied |")
        lines.append("|---|---|")
        for method in sorted(rename["totals"]["by_method"]):
            lines.append("| %s | %d |" % (method, rename["totals"]["by_method"][method]))
        lines.append("")

    if not meta.get("skip_downstream", False):
        lines.append("## Downstream (recovered names unlock the layout prior)")
        lines.append("")
        lines.append("| binary | rows with stl_prior=1 (TREXIDA_OP=10) | "
                     "rows with stl_prior=1 (baseline TREXIDA_OP=2) |")
        lines.append("|---|---|---|")
        for rec in meta.get("eval", []):
            if "skipped" in rec or "error" in rec:
                continue
            lines.append("| %s | %s | %s |"
                         % (rec["name"], rec.get("stl_prior_with", 0),
                            rec.get("stl_prior_base", 0)))
        lines.append("")

    if skipped:
        lines.append("## Skipped")
        lines.append("")
        for rec in skipped:
            lines.append("- %s: %s" % (rec["name"], rec.get("skipped", "")))
        lines.append("")

    md = "\n".join(lines) + "\n"
    with open(os.path.join(RESULTS, "summary.md"), "w", encoding="utf-8") as handle:
        handle.write(md)

    summary = {
        "meta": meta,
        "aggregate": agg,
        "per_eval": per_eval,
        "rename": rename,
        "skipped": skipped,
    }
    with open(os.path.join(RESULTS, "summary.json"), "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2)

    sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
