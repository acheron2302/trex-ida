"""Accuracy benchmark for TRex type recognition.

Runs the IDA plugin head-less on a corpus of hard C++ structures and on the inter-procedural
fixture, for a matrix of rounding and global-closure variants, then scores the exported
`.trex.structural` result against ground truth:

  * layout:      overlap of (offset, size) field sets, micro precision/recall/F1
  * nesting:     overlap of pointer/by-value field paths, micro precision/recall/F1
  * category:    pointer/float/integer/aggregate/unknown accuracy over matched fields
  * over-unification: recovered field counts, variables per inferred type
  * union counts from the C-like output

Ground truth for the hard corpus comes from IDA's PDB-derived type library of the matching debug
build. The inter-procedural fixture has a small static ground truth.

    python tests/bench/run_bench.py --no-build
    python tests/bench/run_bench.py --fixtures hard_o2 --variants greedy

Exit code 0 only when every requested run produced its exports and the log matched the requested
variant; metric values are reported, not thresholded.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
IDAT = os.path.join(os.environ.get("IDADIR", r"D:\tools\IDA 9.4"), "idat.exe")
DRIVE = os.path.join(REPO, "tests", "e2e", "drive.py")
BUILD = os.path.join(HERE, "build")
RESULTS = os.path.join(HERE, "results")
DB_SUFFIXES = (".i64", ".id0", ".id1", ".id2", ".nam", ".til")

GT_FILTER = (
    "Hard,Inner,Nested,WithString,WithMap,WithVector,WithList,WithShared,Base,Derived,"
    "std::basic_string,std::_String_val,std::map<,std::_Tree,std::_Tree_node,std::_Tree_val,"
    "std::vector<,std::_Vector_val,std::list<,std::_List_node,std::_List_val,"
    "std::shared_ptr<,std::_Ref_count,std::optional<,std::_Optional"
)

VARIANTS = {
    "greedy": {"rounding": "greedy", "closure": "0"},
    "exact": {"rounding": "exact", "closure": "0"},
    "greedy_closure": {"rounding": "greedy", "closure": "1"},
    "exact_closure": {"rounding": "exact", "closure": "1"},
}

FIXTURES = {
    "hard_o2": {
        "exe": os.path.join(BUILD, "stripped", "hard_structures_o2.exe"),
        "debug_exe": os.path.join(BUILD, "debug", "hard_structures_o2.exe"),
        "debug_pdb": os.path.join(BUILD, "debug", "hard_structures_o2.pdb"),
        "op": "8",
        "probe": "bench_entry",
        "params": [
            ("use_inner", 0, "Inner"),
            ("use_nested", 0, "Nested"),
            ("use_string", 0, "WithString"),
            ("use_map", 0, "WithMap"),
            ("use_vector", 0, "WithVector"),
            ("use_list", 0, "WithList"),
            ("use_shared", 0, "WithShared"),
            ("use_derived", 0, "Derived"),
            ("use_hard", 0, "Hard"),
        ],
    },
    "hard_od": {
        "exe": os.path.join(BUILD, "stripped", "hard_structures_od.exe"),
        "debug_exe": os.path.join(BUILD, "debug", "hard_structures_od.exe"),
        "debug_pdb": os.path.join(BUILD, "debug", "hard_structures_od.pdb"),
        "op": "8",
        "probe": "bench_entry",
        "params": [
            ("use_inner", 0, "Inner"),
            ("use_nested", 0, "Nested"),
            ("use_string", 0, "WithString"),
            ("use_map", 0, "WithMap"),
            ("use_vector", 0, "WithVector"),
            ("use_list", 0, "WithList"),
            ("use_shared", 0, "WithShared"),
            ("use_derived", 0, "Derived"),
            ("use_hard", 0, "Hard"),
        ],
    },
    "interproc": {
        "exe": os.path.join(REPO, "tests", "e2e", "interproc.exe"),
        "debug_exe": None,
        "debug_pdb": None,
        "op": "2",
        "probe": None,
        "params": [
            ("use_a", 0, "A"),
            ("use_b", 0, "B"),
        ],
        "static_gt": {
            "types": {
                "A": {
                    "kind": "struct",
                    "size": 8,
                    "fields": [
                        {"name": "x", "offset": 0, "size": 4, "type": "int32_t",
                         "is_ptr": False, "target": "", "is_array": False,
                         "elem_size": 0, "count": 0},
                        {"name": "y", "offset": 4, "size": 4, "type": "int32_t",
                         "is_ptr": False, "target": "", "is_array": False,
                         "elem_size": 0, "count": 0},
                    ],
                },
                "B": {
                    "kind": "struct",
                    "size": 12,
                    "fields": [
                        {"name": "p", "offset": 0, "size": 8, "type": "double",
                         "is_ptr": False, "target": "", "is_array": False,
                         "elem_size": 0, "count": 0},
                        {"name": "q", "offset": 8, "size": 4, "type": "int32_t",
                         "is_ptr": False, "target": "", "is_array": False,
                         "elem_size": 0, "count": 0},
                    ],
                },
            }
        },
    },
}


# --------------------------------------------------------------------------- utilities


def read_text(path):
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()


def run_command(cmd, cwd, env, timeout, log_prefix):
    started = time.time()
    try:
        proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True,
                              timeout=timeout)
        elapsed = time.time() - started
        write_file(os.path.join(cwd, log_prefix + ".stdout.txt"), proc.stdout or "")
        write_file(os.path.join(cwd, log_prefix + ".stderr.txt"), proc.stderr or "")
        return proc.returncode, elapsed, None
    except subprocess.TimeoutExpired as exc:
        elapsed = time.time() - started
        write_file(os.path.join(cwd, log_prefix + ".stdout.txt"),
                   exc.stdout or "" if isinstance(exc.stdout, str) else "")
        write_file(os.path.join(cwd, log_prefix + ".stderr.txt"),
                   exc.stderr or "" if isinstance(exc.stderr, str) else "")
        return None, elapsed, "timeout after %ss" % timeout
    except OSError as exc:
        return None, time.time() - started, str(exc)


def write_file(path, text):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


# --------------------------------------------------------------------------- structural parser


def parse_structural(path):
    """Parse `.trex.structural` into {type_name: record}; record values are lists/ints/strings."""
    var_map = {}
    types = {}
    mode = None
    current = None
    for raw in read_text(path).splitlines():
        if raw == "VAR_MAP":
            mode = "vars"
            current = None
            continue
        if raw == "STRUCTURAL_TYPES":
            mode = "types"
            current = None
            continue
        if not raw:
            continue
        if mode == "vars":
            if raw.startswith("\t\t"):
                continue
            if raw.startswith("\t"):
                parts = raw[1:].split("\t")
                if len(parts) >= 2:
                    var_map[parts[0]] = parts[1]
            continue
        if mode != "types":
            continue
        if raw.startswith("\t\t"):
            if current is None:
                continue
            parts = raw[2:].split("\t")
            key = parts[0]
            value = parts[1] if len(parts) > 1 else ""
            rec = types[current]
            if key == "UPPER_BOUND_SIZE":
                rec["upper_bound_size"] = int(value)
            elif key == "COPY_SIZES":
                rec["copy_sizes"] = parse_int_set(value)
            elif key == "POINTER_TO":
                rec["pointer_to"] = value
            elif key == "COLOCATED_STRUCT_FIELDS":
                if len(parts) >= 3:
                    rec["colocated"].append((int(parts[1]), parts[2]))
            elif key == "OBSERVED_ARRAY":
                rec["observed_array"] = True
            elif key == "INTEGER_OPS":
                rec["integer_ops"] = parse_op_sizes(value)
            elif key == "BOOLEAN_OPS":
                rec["boolean_ops"] = parse_op_sizes(value)
            elif key == "FLOAT_OPS":
                rec["float_ops"] = parse_op_sizes(value)
        elif raw.startswith("\t"):
            current = raw.strip()
            types[current] = {
                "upper_bound_size": None,
                "copy_sizes": set(),
                "pointer_to": None,
                "colocated": [],
                "observed_array": False,
                "integer_ops": set(),
                "boolean_ops": set(),
                "float_ops": set(),
            }
    return var_map, types


def parse_int_set(text):
    return {int(x) for x in re.findall(r"\d+", text)}


def parse_op_sizes(text):
    sizes = set()
    for name in re.findall(r"[A-Za-z][A-Za-z0-9_]*", text):
        match = re.search(r"_(\d+)$", name)
        if match:
            sizes.add(int(match.group(1)))
    return sizes


def observed_size(rec):
    res = rec["upper_bound_size"]
    sizes = []
    sizes.extend(rec["copy_sizes"])
    sizes.extend(rec["integer_ops"])
    sizes.extend(rec["float_ops"])
    sizes.extend(rec["boolean_ops"])
    for size in sorted(sizes):
        cur = res if res is not None else size
        if cur < size:
            cur = size
        if rec["upper_bound_size"] is not None and cur > rec["upper_bound_size"]:
            cur = rec["upper_bound_size"]
        res = cur
    return res


def recovered_field_map(types, type_name):
    """offset -> type name, including the head at offset 0."""
    rec = types.get(type_name)
    if rec is None:
        return {}
    out = {}
    head = observed_size(rec)
    if head is not None:
        out[0] = type_name
    for offset, field_type in rec["colocated"]:
        field = types.get(field_type)
        if field is None:
            continue
        if observed_size(field) is not None:
            out[offset] = field_type
    return out


def recovered_layout(types, type_name):
    field_map = recovered_field_map(types, type_name)
    out = set()
    for offset, field_type in field_map.items():
        size = observed_size(types[field_type])
        if size is not None:
            out.add((offset, size))
    return out


# --------------------------------------------------------------------------- ground truth


def resolve_gt(gt, name):
    if not name:
        return None
    candidates = [name]
    for prefix in ("struct ", "class ", "union "):
        if name.startswith(prefix):
            candidates.append(name[len(prefix):])
            break
    for candidate in candidates:
        if candidate in gt["types"]:
            return candidate
    return None


def gt_layout(record):
    return {(int(f["offset"]), int(f["size"])) for f in record["fields"]}


def field_is_pointer(field):
    if field.get("is_ptr"):
        return True
    return field.get("type", "").rstrip().endswith("*")


def gt_nesting(gt, type_name, depth=0, seen=None):
    if seen is None:
        seen = set()
    record = gt["types"].get(type_name)
    if record is None or depth >= 4 or type_name in seen:
        return set()
    seen = seen | {type_name}
    out = set()
    for field in record["fields"]:
        if field.get("is_array"):
            continue
        offset = int(field["offset"])
        pointer = field_is_pointer(field)
        step = (offset, 1 if pointer else 0)
        if pointer:
            target = field.get("target") or ""
            target_name = resolve_gt(gt, target)
        else:
            target_name = resolve_gt(gt, field.get("type", ""))
        out.add((step,))
        if target_name is not None and depth + 1 < 4:
            for sub in gt_nesting(gt, target_name, depth + 1, seen):
                out.add((step,) + sub)
    return out


def recovered_nesting(types, type_name, depth=0, seen=None):
    if seen is None:
        seen = set()
    rec = types.get(type_name)
    if rec is None or depth >= 4 or type_name in seen:
        return set()
    seen = seen | {type_name}
    out = set()
    for offset, field_type in rec["colocated"]:
        field = types.get(field_type)
        if field is None or field.get("observed_array"):
            continue
        pointer = field.get("pointer_to") is not None
        step = (offset, 1 if pointer else 0)
        target = field.get("pointer_to") if pointer else field_type
        out.add((step,))
        if target in types and depth + 1 < 4:
            for sub in recovered_nesting(types, target, depth + 1, seen):
                out.add((step,) + sub)
    return out


# --------------------------------------------------------------------------- metrics


def prf(tp, predicted, actual):
    precision = float(tp) / predicted if predicted else 0.0
    recall = float(tp) / actual if actual else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"tp": tp, "predicted": predicted, "actual": actual,
            "precision": precision, "recall": recall, "f1": f1}


def add_counts(total, part):
    total["tp"] += part["tp"]
    total["predicted"] += part["predicted"]
    total["actual"] += part["actual"]


def finalize(total):
    return prf(total["tp"], total["predicted"], total["actual"])


INTEGER_NAMES = {
    "char", "signed char", "unsigned char", "short", "short int", "unsigned short",
    "unsigned short int", "int", "unsigned int", "long", "long int", "unsigned long",
    "unsigned long int", "long long", "unsigned long long", "__int8", "__int16", "__int32",
    "__int64", "unsigned __int8", "unsigned __int16", "unsigned __int32", "unsigned __int64",
    "bool", "wchar_t", "int8_t", "uint8_t", "int16_t", "uint16_t", "int32_t", "uint32_t",
    "int64_t", "uint64_t", "size_t", "ptrdiff_t",
}
FLOAT_NAMES = {"float", "double", "long double"}


def gt_category(gt, field):
    if field_is_pointer(field):
        return "pointer"
    name = field.get("type", "").strip()
    for prefix in ("struct ", "class ", "union "):
        if name.startswith(prefix):
            name = name[len(prefix):]
            break
    if resolve_gt(gt, name) is not None:
        return "aggregate"
    if name in FLOAT_NAMES:
        return "float"
    if name in INTEGER_NAMES:
        return "integer"
    return "unknown"


def recovered_category(types, type_name):
    rec = types.get(type_name)
    if rec is None:
        return "unknown"
    if rec.get("pointer_to") is not None:
        return "pointer"
    if rec["float_ops"]:
        return "float"
    if rec["colocated"] or rec.get("observed_array"):
        return "aggregate"
    if rec["integer_ops"] or rec["copy_sizes"]:
        return "integer"
    return "unknown"


def category_accuracy(gt, types, gt_record, recovered_type):
    gt_fields = {int(f["offset"]): f for f in gt_record["fields"]}
    field_map = recovered_field_map(types, recovered_type)
    correct = 0
    compared = 0
    for offset, gt_field in gt_fields.items():
        if offset not in field_map:
            continue
        gt_size = int(gt_field["size"])
        rec_type = field_map[offset]
        rec_size = observed_size(types[rec_type])
        if rec_size is None or rec_size != gt_size:
            continue
        compared += 1
        if gt_category(gt, gt_field) == recovered_category(types, rec_type):
            correct += 1
    return correct, compared


def layout_metric(gt, types, gt_record, recovered_type):
    actual = gt_layout(gt_record)
    predicted = recovered_layout(types, recovered_type)
    return prf(len(actual & predicted), len(predicted), len(actual))


def nesting_metric(gt, types, gt_record_name, recovered_type):
    actual = gt_nesting(gt, gt_record_name)
    predicted = recovered_nesting(types, recovered_type)
    return prf(len(actual & predicted), len(predicted), len(actual))


# --------------------------------------------------------------------------- run plumbing


def build_fixtures():
    if not os.path.exists(IDAT):
        sys.exit("idat.exe not found under IDADIR=%s" % os.path.dirname(IDAT))
    r = subprocess.run(["cmd", "/c", os.path.join(HERE, "build_fixtures.bat")],
                       cwd=HERE)
    if r.returncode != 0:
        sys.exit("benchmark fixture build failed")
    interproc = os.path.join(REPO, "tests", "e2e", "interproc.exe")
    if not os.path.exists(interproc):
        r = subprocess.run(["cmd", "/c",
                            os.path.join(REPO, "tests", "e2e", "build-interproc.bat")],
                           cwd=os.path.join(REPO, "tests", "e2e"))
        if r.returncode != 0:
            sys.exit("interproc fixture build failed")


def load_groundtruth(name, cfg, timeout):
    if "static_gt" in cfg:
        return cfg["static_gt"]

    gt_dir = os.path.join(RESULTS, name, "groundtruth")
    os.makedirs(gt_dir, exist_ok=True)
    json_path = os.path.join(gt_dir, "groundtruth.json")
    if os.path.exists(json_path):
        try:
            with open(json_path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
            if data.get("types"):
                return data
        except (OSError, ValueError):
            pass

    if not os.path.exists(cfg["debug_exe"]) or not os.path.exists(cfg["debug_pdb"]):
        sys.exit("debug fixture/PDB missing: %s / %s" % (cfg["debug_exe"], cfg["debug_pdb"]))
    debug_exe = os.path.join(gt_dir, os.path.basename(cfg["debug_exe"]))
    debug_pdb = os.path.join(gt_dir, os.path.basename(cfg["debug_pdb"]))
    shutil.copy2(cfg["debug_exe"], debug_exe)
    shutil.copy2(cfg["debug_pdb"], debug_pdb)

    env = dict(os.environ)
    env["TREXIDA_GT_OUT"] = json_path
    env["TREXIDA_GT_FILTER"] = GT_FILTER
    for stale in (json_path,):
        if os.path.exists(stale):
            os.remove(stale)
    log_path = os.path.join(gt_dir, "ida.log")
    code, _elapsed, error = run_command(
        [IDAT, "-A", "-L" + log_path, "-S" + os.path.join(HERE, "dump_groundtruth.py"),
         debug_exe],
        gt_dir, env, timeout, "groundtruth")
    log = read_text(log_path) if os.path.exists(log_path) else ""
    if error or code != 0 or not os.path.exists(json_path):
        sys.exit("ground-truth dump failed for %s (exit %s, %s); filter=%s; debug=%s\n%s"
                 % (name, code, error, GT_FILTER, debug_exe, log[-4000:]))
    with open(json_path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not data.get("types"):
        sys.exit("ground-truth dump for %s produced no filtered type; filter=%s; debug=%s"
                 % (name, GT_FILTER, debug_exe))
    return data


def parse_vars(path):
    rows = []
    for line in read_text(path).splitlines()[1:]:
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        rows.append({
            "func_ea": parts[0],
            "func": parts[1],
            "variable": parts[2],
            "kind": parts[3],
            "inferred_type": parts[-1],
        })
    return rows


PROBE_RE = re.compile(r"\[trexida\] probe function: ([^@\s]+)")
ROUNDING_RE = re.compile(r"\[trexida\] rounding: ([^\s]+)")
CLOSURE_RE = re.compile(
    r"\[trexida\] global closure: (\d+) node\(s\), (\d+) ref edge\(s\), "
    r"(\d+) deref edge\(s\), (\d+) class\(es\), (\d+) merge\(s\), (\d+) rejected, "
    r"(\d+) hub skip\(s\), max class (\d+)")
FALLBACK_RE = re.compile(r"\((\d+) failed, (\d+) lifted instruction\(s\), (\d+) fallback\(s\)")


def parse_log(log, cfg):
    info = {}
    match = PROBE_RE.search(log)
    info["probe"] = match.group(1) if match else None
    match = ROUNDING_RE.search(log)
    info["rounding"] = match.group(1) if match else None
    match = re.search(r"\[trexida\] global layout closure: (on|off)", log)
    info["closure"] = match.group(1) if match else None
    match = CLOSURE_RE.search(log)
    info["closure_stats"] = None
    if match:
        values = [int(x) for x in match.groups()]
        info["closure_stats"] = {
            "nodes": values[0], "ref_edges": values[1], "deref_edges": values[2],
            "classes": values[3], "merges": values[4], "rejected": values[5],
            "hub_skips": values[6], "max_class": values[7],
        }
    matches = FALLBACK_RE.findall(log)
    info["fallbacks"] = int(matches[-1][2]) if matches else None
    return info


def parse_unions(c_text):
    total = 0
    max_alternatives = 0
    for match in re.finditer(r"\bunion\s+t\d+\s*\{", c_text):
        total += 1
        depth = 1
        index = match.end()
        while index < len(c_text) and depth:
            if c_text[index] == "{":
                depth += 1
            elif c_text[index] == "}":
                depth -= 1
            index += 1
        body = c_text[match.end():index - 1]
        alternatives = 0
        depth = 0
        for ch in body:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            elif ch == ";" and depth == 0:
                alternatives += 1
        max_alternatives = max(max_alternatives, alternatives)
    return total, max_alternatives


def arg_rows(vars_rows, function_name):
    rows = [r for r in vars_rows if r["func"] == function_name and r["kind"] == "arg"]
    names = [r["variable"] for r in rows]
    shaped = all(name == "this" or re.fullmatch(r"a\d+", name) for name in names)

    def key(item):
        position, row = item
        name = row["variable"]
        if name == "this":
            return (0, 0, position)
        match = re.fullmatch(r"a(\d+)", name)
        if match:
            return (1, int(match.group(1)), position)
        return (2, position, position)

    if shaped:
        rows = [row for _, row in sorted(enumerate(rows), key=key)]
    return rows


def resolve_inferred(types, inferred):
    if not inferred or inferred == "-":
        return None
    text = inferred.strip()
    for prefix in ("struct ", "class ", "union ", "const "):
        if text.startswith(prefix):
            text = text[len(prefix):]
            break
    pointer = text.endswith("*")
    base = text[:-1].strip() if pointer else text
    rec = types.get(base)
    if rec is None:
        return None
    if pointer:
        return rec.get("pointer_to")
    return base


def match_parameter(types, var_map, vars_rows, function_name, index):
    rows = arg_rows(vars_rows, function_name)
    if len(rows) <= index:
        return None
    row = rows[index]
    # The report's `inferred_type` is the *printed* C name (assigned in printing order), not the
    # structural container index. VAR_MAP is keyed by the very same variable identity, so join on
    # it; fall back to the printed name only when the variable is absent from the map.
    key = "%s@%s@%s" % (row["variable"], row["func"], row["func_ea"].lower())
    structural = var_map.get(key)
    if structural:
        rec = types.get(structural)
        if rec is not None:
            return rec.get("pointer_to") or structural
    return resolve_inferred(types, row["inferred_type"])


# --------------------------------------------------------------------------- scoring


def score_run(name, cfg, gt, types, var_map, vars_rows, c_text, log):
    layout_total = {"tp": 0, "predicted": 0, "actual": 0}
    nesting_total = {"tp": 0, "predicted": 0, "actual": 0}
    category_correct = 0
    category_compared = 0

    for function_name, index, gt_name in cfg["params"]:
        if resolve_gt(gt, gt_name) is None:
            raise RuntimeError("%s: ground truth is missing top-level type %s"
                               % (name, gt_name))
        gt_name = resolve_gt(gt, gt_name)
        recovered = match_parameter(types, var_map, vars_rows, function_name, index)
        if recovered is None or recovered not in types:
            continue
        gt_record = gt["types"][gt_name]
        layout = layout_metric(gt, types, gt_record, recovered)
        add_counts(layout_total, layout)
        nesting = nesting_metric(gt, types, gt_name, recovered)
        if layout["actual"] or layout["predicted"]:
            add_counts(nesting_total, nesting)
        correct, compared = category_accuracy(gt, types, gt_record, recovered)
        category_correct += correct
        category_compared += compared

    structs = 0
    max_fields = 0
    over_32 = 0
    for rec in types.values():
        if not rec["colocated"]:
            continue
        structs += 1
        fields = len(rec["colocated"]) + 1
        max_fields = max(max_fields, fields)
        if fields > 32:
            over_32 += 1

    vars_per_type = {}
    for row in vars_rows:
        inferred = row["inferred_type"]
        if not inferred or inferred == "-":
            continue
        vars_per_type[inferred] = vars_per_type.get(inferred, 0) + 1
    max_vars = max(vars_per_type.values()) if vars_per_type else 0

    unions, max_alternatives = parse_unions(c_text)
    log_info = parse_log(log, cfg)

    return {
        "fixture": name,
        "variant": None,
        "layout": finalize(layout_total),
        "nesting": finalize(nesting_total),
        "category": {
            "correct": category_correct,
            "compared": category_compared,
            "accuracy": (float(category_correct) / category_compared
                         if category_compared else 0.0),
        },
        "structs": structs,
        "unions": unions,
        "max_union_alternatives": max_alternatives,
        "max_fields": max_fields,
        "structs_over_32_fields": over_32,
        "max_vars_per_type": max_vars,
        "fallbacks": log_info["fallbacks"],
        "closure": log_info["closure"],
        "closure_stats": log_info["closure_stats"],
    }


def hard_field_rows(name, cfg, gt, types, var_map, vars_rows, notes):
    rows = []
    for function_name, index, top_name in cfg["params"]:
        gt_name = resolve_gt(gt, top_name)
        if gt_name is None:
            raise RuntimeError("%s: ground truth is missing top-level type %s" % (name, top_name))
        top_record = gt["types"][gt_name]
        recovered_top = match_parameter(types, var_map, vars_rows, function_name, index)
        recovered_fields = recovered_field_map(types, recovered_top) if recovered_top else {}

        for field in top_record["fields"]:
            field_name = field.get("name") or ("field_%d" % int(field["offset"]))
            offset = int(field["offset"])
            pointer = field_is_pointer(field)
            if pointer:
                gt_type = field.get("target") or field.get("type", "")
            else:
                gt_type = field.get("type", "")
            row = {
                "fixture": name,
                "wrapper": gt_name,
                "label": "%s.%s" % (gt_name, field_name),
                "field": field_name,
                "offset": offset,
                "gt_type": gt_type,
                "recovered_type": "n/a",
                "layout": "n/a",
                "nesting": "n/a",
            }

            if not recovered_top:
                rows.append(row)
                notes.append("%s: %s.%s: parameter %s[%d] was not matched"
                             % (name, gt_name, field_name, function_name, index))
                continue
            recovered_field = recovered_fields.get(offset)
            if recovered_field is None:
                rows.append(row)
                notes.append("%s: %s.%s: no recovered field at offset %d"
                             % (name, gt_name, field_name, offset))
                continue

            recovered_type = None
            if pointer:
                rec = types.get(recovered_field)
                recovered_type = rec.get("pointer_to") if rec else None
            else:
                recovered_type = recovered_field
            row["recovered_type"] = recovered_type or "n/a"
            if recovered_type is None:
                notes.append("%s: %s.%s: recovered field is not a pointer"
                             % (name, gt_name, field_name))
                rows.append(row)
                continue

            gt_nested = resolve_gt(gt, gt_type)
            if gt_nested is None:
                notes.append("%s: %s.%s: no ground-truth record for %s"
                             % (name, gt_name, field_name, gt_type or "<empty>"))
                rows.append(row)
                continue
            if recovered_type not in types:
                notes.append("%s: %s.%s: recovered type %s is not in the structural output"
                             % (name, gt_name, field_name, recovered_type))
                rows.append(row)
                continue

            layout = layout_metric(gt, types, gt["types"][gt_nested], recovered_type)
            nesting = nesting_metric(gt, types, gt_nested, recovered_type)
            row["layout"] = "%.4f/%.4f/%.4f" % (layout["precision"], layout["recall"],
                                                layout["f1"])
            row["nesting"] = "%.4f/%.4f/%.4f" % (nesting["precision"], nesting["recall"],
                                                  nesting["f1"])
            rows.append(row)
    return rows


def run_variant(name, cfg, variant_name, gt, timeout):
    variant = VARIANTS[variant_name]
    out_dir = os.path.join(RESULTS, name, variant_name)
    if os.path.isdir(out_dir):
        shutil.rmtree(out_dir)
    os.makedirs(out_dir, exist_ok=True)

    input_exe = os.path.join(out_dir, "input.exe")
    shutil.copy2(cfg["exe"], input_exe)
    for suffix in DB_SUFFIXES:
        stale = input_exe + suffix
        if os.path.exists(stale):
            os.remove(stale)

    env = dict(os.environ)
    env["TREXIDA_OUTPUT_DIR"] = out_dir
    env["TREXIDA_OP"] = cfg["op"]
    env["TREXIDA_INTERPROC"] = "1"
    env["TREXIDA_ROUNDING"] = variant["rounding"]
    env["TREXIDA_GLOBAL_CLOSURE"] = variant["closure"]
    env.pop("TREXIDA_PROBE_EA", None)
    if cfg.get("probe"):
        env["TREXIDA_PROBE_NAME"] = cfg["probe"]
    else:
        env.pop("TREXIDA_PROBE_NAME", None)

    log_path = os.path.join(out_dir, "ida.log")
    code, elapsed, error = run_command(
        [IDAT, "-A", "-L" + log_path, "-S" + DRIVE, "input.exe"],
        out_dir, env, timeout, "run")
    log = read_text(log_path) if os.path.exists(log_path) else ""

    problems = []
    if error:
        problems.append(error)
    if code != 0:
        problems.append("exit code %s" % code)
    for suffix in (".trex.structural", ".trex.c", ".trex.vars.tsv"):
        if not os.path.exists(input_exe + suffix):
            problems.append("missing export %s" % os.path.basename(input_exe + suffix))
    if problems:
        return {"fixture": name, "variant": variant_name, "ok": False,
                "problems": problems, "seconds": round(elapsed, 2)}, []

    log_info = parse_log(log, cfg)
    expected_rounding = ("upstream-greedy" if variant["rounding"] == "greedy"
                         else "exact-weighted-precision")
    if log_info["rounding"] != expected_rounding:
        problems.append("rounding log %r != %r" % (log_info["rounding"], expected_rounding))
    expected_closure = "on" if variant["closure"] != "0" else "off"
    if log_info["closure"] != expected_closure:
        problems.append("closure log %r != %r" % (log_info["closure"], expected_closure))
    if cfg.get("probe") and log_info["probe"] != cfg["probe"]:
        problems.append("probe function log %r != %r" % (log_info["probe"], cfg["probe"]))

    if problems:
        return {"fixture": name, "variant": variant_name, "ok": False,
                "problems": problems, "seconds": round(elapsed, 2)}, []

    var_map, types = parse_structural(input_exe + ".trex.structural")
    vars_rows = parse_vars(input_exe + ".trex.vars.tsv")
    c_text = read_text(input_exe + ".trex.c")

    try:
        result = score_run(name, cfg, gt, types, var_map, vars_rows, c_text, log)
        row_notes = []
        field_rows = []
        if "static_gt" not in cfg:
            field_rows = hard_field_rows(name, cfg, gt, types, var_map, vars_rows, row_notes)
    except RuntimeError as exc:
        return {"fixture": name, "variant": variant_name, "ok": False,
                "problems": [str(exc)], "seconds": round(elapsed, 2)}, []

    result["variant"] = variant_name
    result["ok"] = True
    result["seconds"] = round(elapsed, 2)
    result["problems"] = []
    result["log"] = log_info
    if "static_gt" not in cfg:
        result["notes"] = row_notes
    return result, field_rows


# --------------------------------------------------------------------------- report


def fmt(value):
    return "%.4f" % value


def write_summary(all_results, field_rows):
    main = [
        "# Type recognition benchmark",
        "",
        "| fixture | variant | layout P | layout R | layout F1 | nesting P | nesting R | "
        "nesting F1 | category accuracy | structs | unions | max fields | max vars/type | "
        "fallbacks | seconds |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for result in all_results:
        layout = result.get("layout", {})
        nesting = result.get("nesting", {})
        category = result.get("category", {})
        main.append(
            "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |"
            % (
                result["fixture"], result["variant"],
                fmt(layout.get("precision", 0.0)), fmt(layout.get("recall", 0.0)),
                fmt(layout.get("f1", 0.0)),
                fmt(nesting.get("precision", 0.0)), fmt(nesting.get("recall", 0.0)),
                fmt(nesting.get("f1", 0.0)),
                fmt(category.get("accuracy", 0.0)),
                result.get("structs", 0),
                "%d (max %d)" % (result.get("unions", 0),
                                 result.get("max_union_alternatives", 0)),
                result.get("max_fields", 0),
                result.get("max_vars_per_type", 0),
                result.get("fallbacks", 0),
                result.get("seconds", 0.0),
            ))

    lines = main + ["", "## Hard-structure fields", "",
                    "| fixture | variant | type.field | wrapper | field | gt type | "
                    "recovered type | layout P/R/F1 | nesting P/R/F1 |",
                    "|---|---|---|---|---|---|---|---|---|"]
    if field_rows:
        for row in field_rows:
            lines.append("| %s | %s | %s | %s | %s | %s | %s | %s | %s |"
                         % (row["fixture"], row["variant"], row["label"],
                            row["wrapper"], row["field"], row["gt_type"] or "n/a",
                            row["recovered_type"], row["layout"], row["nesting"]))
    else:
        lines.append("| n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a |")

    lines += ["", "## Over-unification and closure", "",
              "| fixture | variant | structs > 32 fields | closure | nodes | ref | deref | "
              "classes | merges | rejected | hub skips | max class |",
              "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for result in all_results:
        stats = result.get("closure_stats") or {}
        lines.append(
            "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |"
            % (result["fixture"], result["variant"], result.get("structs_over_32_fields", 0),
               result.get("closure", "n/a"),
               stats.get("nodes", "n/a"), stats.get("ref_edges", "n/a"),
               stats.get("deref_edges", "n/a"), stats.get("classes", "n/a"),
               stats.get("merges", "n/a"), stats.get("rejected", "n/a"),
               stats.get("hub_skips", "n/a"), stats.get("max_class", "n/a")))

    write_file(os.path.join(RESULTS, "summary.md"), "\n".join(lines) + "\n")

    payload = {
        "runs": all_results,
        "hard_fields": field_rows,
        "notes": [note for result in all_results for note in result.get("notes", [])],
    }
    write_file(os.path.join(RESULTS, "summary.json"), json.dumps(payload, indent=2))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-build", action="store_true")
    parser.add_argument("--fixtures", default="hard_o2,hard_od,interproc")
    parser.add_argument("--variants", default="greedy,exact,greedy_closure,exact_closure")
    parser.add_argument("--timeout", type=int, default=600)
    args = parser.parse_args()

    fixture_names = [x for x in args.fixtures.split(",") if x]
    variant_names = [x for x in args.variants.split(",") if x]
    for name in fixture_names:
        if name not in FIXTURES:
            sys.exit("unknown fixture %r (known: %s)" % (name, ", ".join(FIXTURES)))
    for name in variant_names:
        if name not in VARIANTS:
            sys.exit("unknown variant %r (known: %s)" % (name, ", ".join(VARIANTS)))

    if not os.path.exists(IDAT):
        sys.exit("idat.exe not found under IDADIR=%s" % os.path.dirname(IDAT))
    if not args.no_build:
        build_fixtures()

    for name in fixture_names:
        if not os.path.exists(FIXTURES[name]["exe"]):
            sys.exit("fixture executable missing: %s (run without --no-build)"
                     % FIXTURES[name]["exe"])

    os.makedirs(RESULTS, exist_ok=True)

    all_results = []
    field_rows = []
    failures = []
    for name in fixture_names:
        cfg = FIXTURES[name]
        gt = load_groundtruth(name, cfg, args.timeout)
        for variant_name in variant_names:
            print("running %s/%s ..." % (name, variant_name), flush=True)
            result, rows = run_variant(name, cfg, variant_name, gt, args.timeout)
            if result.get("ok"):
                print("  layout %.4f/%.4f/%.4f  nesting %.4f/%.4f/%.4f  category %.4f  "
                      "%.1fs"
                      % (result["layout"]["precision"], result["layout"]["recall"],
                         result["layout"]["f1"], result["nesting"]["precision"],
                         result["nesting"]["recall"], result["nesting"]["f1"],
                         result["category"]["accuracy"], result["seconds"]), flush=True)
            else:
                print("  FAILED: %s" % "; ".join(result["problems"]), flush=True)
                failures.append("%s/%s: %s" % (name, variant_name,
                                               "; ".join(result["problems"])))
            for row in rows:
                row["variant"] = variant_name
                field_rows.append(row)
            all_results.append(result)

    write_summary(all_results, field_rows)
    print("\nwrote %s" % os.path.join(RESULTS, "summary.md"))
    if failures:
        print("\n%d run(s) failed" % len(failures))
        for failure in failures:
            print("  - " + failure)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
