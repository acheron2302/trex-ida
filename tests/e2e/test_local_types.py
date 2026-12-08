"""Verifies the native local types `trexida:apply` installs.

Runs two IDA sessions: the first reconstructs types for all functions (2) and applies them to the
database (4); the second opens the resulting type library and dumps every aggregate and member
(verify_local_types.py). Nothing in the suite opened the type library before, so this is what
proves the aggregates really landed with the offsets the analysis recovered.

    python tests/e2e/test_local_types.py            # build fixture if needed
    python tests/e2e/test_local_types.py --no-build

Exit code 0 = the local types are present, correctly laid out, and used by at least one variable.
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
IDA = os.environ.get("IDADIR", r"D:\tools\IDA 9.4")
IDAT = os.path.join(IDA, "idat.exe")
FIXTURE = os.path.join(HERE, "fixture.exe")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-build", action="store_true")
    args = ap.parse_args()

    if not args.no_build:
        r = subprocess.run(["cmd", "/c", os.path.join(HERE, "build-fixture.bat")], cwd=HERE)
        if r.returncode != 0:
            sys.exit("fixture build failed")

    out_dir = tempfile.mkdtemp(prefix="trexida-localtypes-")
    for suffix in (".i64", ".id0", ".id1", ".id2", ".nam", ".til"):
        stale = FIXTURE + suffix
        if os.path.exists(stale):
            try:
                os.remove(stale)
            except OSError:
                pass

    # The fixture is copied into the run's own directory: the database files next to the
    # shared fixture belong to whatever IDA session has it open, and a stale database from an
    # earlier run makes IDA ask to overwrite it (in batch mode: fail).
    fixture = os.path.join(out_dir, os.path.basename(FIXTURE))
    shutil.copyfile(FIXTURE, fixture)

    log = os.path.join(out_dir, "ida.log")
    env = dict(os.environ)
    env["TREXIDA_OUTPUT_DIR"] = out_dir
    env["TREXIDA_OP"] = "2"  # infer all, then apply to the database
    subprocess.run([IDAT, "-A", "-L" + log, "-S" + os.path.join(HERE, "drive.py"), fixture],
                   env=env, cwd=out_dir, capture_output=True, text=True, timeout=1800)

    check_log = os.path.join(out_dir, "local_types.log")
    subprocess.run(
        [IDAT, "-A", "-L" + check_log, "-S" + os.path.join(HERE, "verify_local_types.py"), fixture],
        env=env, cwd=out_dir, capture_output=True, text=True, timeout=1800)
    with open(check_log, "r", errors="replace") as f:
        written = f.read()

    with open(log, "r", errors="replace") as f:
        text = f.read()

    failures = []

    def check(cond, what):
        print(("PASS  " if cond else "FAIL  ") + what)
        if not cond:
            failures.append(what)

    # ---- parse the verifier's output
    types = {}          # name -> {"kind", "size", "members": [(name, off, size, gap, type)]}
    var_types = []
    for line in written.splitlines():
        m = re.match(r"LOCAL_TYPE (\S+) (struct|union) size=(\d+) nmembers=(\d+)$", line)
        if m:
            types[m.group(1)] = {"kind": m.group(2), "size": int(m.group(3)), "members": []}
            continue
        m = re.match(r"LOCAL_MEMBER (\S+) (\S+) off=(\d+) size=(\d+) gap=([01]) type=(.*)$", line)
        if m:
            entry = types.get(m.group(1))
            if entry is None:
                failures.append("member of an unknown type: " + line)
                continue
            entry["members"].append(
                (m.group(2), int(m.group(3)), int(m.group(4)), int(m.group(5)), m.group(6)))
            continue
        m = re.match(r"LOCAL_VAR ([0-9A-Fa-f]+) (\S+) (.*)$", line)
        if m:
            var_types.append(m.group(3))
            continue
        m = re.match(r"LOCAL_DOUBLE_PTR_BAD (\S+) (\S+) type=(.*) depth=(\d+)$", line)
        if m:
            failures.append("double pointer installed with %s level(s): %s"
                            % (m.group(4), line))
            continue

    # Trex aggregates are the ones carrying our own member names; the library also holds IDA's
    # MSVC records, which answer to neither.
    def is_trex(entry):
        return any(re.match(r"^(gap_)?(field|alt)_\d+$", m[0]) for m in entry["members"])

    # ---- 1. the apply action still writes variable types
    m = re.search(r"applied inferred types: (\d+) variable\(s\) updated", text)
    check(m is not None and int(m.group(1)) > 0,
          "apply action updated variable types (got %s)" % (m.group(1) if m else "nothing"))

    # ---- 1b. a member the printer spelled `T**` is installed as a pointer to a pointer: the
    #         write-back builds one pointer level at a time.
    m = re.search(r"LOCAL_DOUBLE_PTR (\d+) ok, (\d+) bad", written)
    check(m is not None and int(m.group(2)) == 0,
          "every `T**` member is installed as a pointer to a pointer (%s)"
          % (m.group(0) if m else "no report"))

    # ---- 2. at least one aggregate reached the type library. Trex aggregates are the `tN`-named
    #        ones; the library also holds IDA's own MSVC records.
    structs = [n for n in types
               if re.fullmatch(r"t\d+", n) and types[n]["kind"] == "struct"]
    check(len(structs) > 0, "%d trex struct(s) in the local type library" % len(structs))

    # ---- 3. members are ordered and never overlap. Only structs can be checked for overlap:
    #        every union alternative starts at 0 by construction.
    overlapping = []
    out_of_order = []
    for name, entry in sorted(types.items()):
        # The ordering check walks the members as the verifier printed them: comparing the sorted
        # copy with itself could never fail.
        for a, b in zip(entry["members"], entry["members"][1:]):
            if a[1] > b[1]:
                out_of_order.append("%s: %s@%d before %s@%d" % (name, a[0], a[1], b[0], b[1]))
        members = sorted(entry["members"], key=lambda x: x[1])
        for a, b in zip(members, members[1:]):
            if entry["kind"] == "struct" and a[1] + a[2] > b[1]:
                overlapping.append("%s: %s [%d,%d) overlaps %s@%d"
                                   % (name, a[0], a[1], a[1] + a[2], b[0], b[1]))
    check(not out_of_order, "every aggregate's members are sorted by offset (%s)" % out_of_order[:3])
    check(not overlapping, "no aggregate has overlapping members (%s)" % overlapping[:3])

    # ---- 4. `field_<n>` really is at byte offset n. This is the regression the old hex-decoding
    #        text path could not pass for any n >= 10.
    bad_names = []
    for name, entry in sorted(types.items()):
        for mname, off, size, gap, printed in entry["members"]:
            fm = re.match(r"^field_(\d+)$", mname)
            if fm and off != 8 * int(fm.group(1), 10):
                bad_names.append("%s.%s at bit %d, expected %d" % (name, mname, off, 8 * int(fm.group(1), 10)))
    check(not bad_names, "field_<decimal> members sit at their decimal offset (%s)" % bad_names[:3])

    # ---- 5. gap members cover exactly the bytes between their neighbours
    bad_gaps = []
    gap_total = 0
    bad_union_gaps = []
    for name, entry in sorted(types.items()):
        if not is_trex(entry):
            continue
        members = sorted(entry["members"], key=lambda x: x[1])
        for i, (mname, off, size, gap, printed) in enumerate(members):
            if not gap:
                continue
            gap_total += 1
            if entry["kind"] == "union":
                # Every alternative sits at 0, so "the bytes up to the next member" is degenerate.
                # An unrepresentable alternative stands for the whole union, so it spans it.
                if size != entry["size"] * 8:
                    bad_union_gaps.append("%s.%s size=%d expected %d"
                                          % (name, mname, size, entry["size"] * 8))
                continue
            if i + 1 < len(members):
                expect = members[i + 1][1] - off
            else:
                expect = entry["size"] * 8 - off
            if size != expect:
                bad_gaps.append("%s.%s size=%d expected %d" % (name, mname, size, expect))
    check(gap_total > 0, "%d gap member(s) installed" % gap_total)
    check(not bad_gaps, "gap members span exactly their uncovered bytes (%s)" % bad_gaps[:3])
    check(not bad_union_gaps, "every union gap spans its union (%s)" % bad_union_gaps[:3])

    # ---- 6. every byte of a trex struct is accounted for, and no member is zero-width.
    #        A member that occupies nothing (an unresolved `T[]`, a slot of unknown extent) or an
    #        implicit hole both mean the layout is only partly recovered: the decompiler then shows
    #        a member that covers nothing, or bytes no member reaches. Trex types are the ones
    #        carrying our member names; IDA's own MSVC types may have padding holes.
    uncovered = []
    zero_width = []
    for name, entry in sorted(types.items()):
        if not is_trex(entry):
            continue
        for mname, off, size, gap, printed in entry["members"]:
            if size == 0:
                zero_width.append("%s.%s" % (name, mname))
        if entry["kind"] != "struct" or entry["size"] == 0:
            continue
        covered = bytearray(entry["size"])
        for mname, off, size, gap, printed in entry["members"]:
            for b in range(off // 8, min(entry["size"], (off + size) // 8)):
                covered[b] = 1
        missing = [b for b, v in enumerate(covered) if not v]
        if missing:
            uncovered.append("%s: %d byte(s) at %s" % (name, len(missing), missing[:3]))
    check(not zero_width, "no trex member is zero-width (%s)" % zero_width[:3])
    check(not uncovered, "every byte of a trex struct is covered (%s)" % uncovered[:3])

    # ---- 7. an unknown element type must not be spelled as a one-byte array. `_BYTE[N][1]` is
    #        an array of N one-byte arrays; the flat `_BYTE[N]` is the same bytes without the
    #        needless inner extent, and a pointer to it is better spelled `void *`.
    nested_blob = []
    for name, entry in sorted(types.items()):
        if not is_trex(entry):
            continue
        for mname, off, size, gap, printed in entry["members"]:
            if re.fullmatch(r"_BYTE\[\d*\]\[\d+\](\s*\*)?", printed.strip()):
                nested_blob.append("%s.%s %s" % (name, mname, printed))
    check(not nested_blob, "no member is an array of one-byte arrays (%s)" % nested_blob[:3])

    # ---- 8. every `tN` an installed member or an applied variable refers to is itself installed,
    #        so nothing renders as an undefined type.
    dangling = []
    for name, entry in sorted(types.items()):
        for mname, off, size, gap, printed in entry["members"]:
            for tok in re.findall(r"\bt\d+\b", printed):
                if tok not in types:
                    dangling.append("%s.%s -> %s" % (name, mname, tok))
    for printed in var_types:
        for tok in re.findall(r"\bt\d+\b", printed):
            if tok not in types:
                dangling.append("variable -> %s" % tok)
    check(not dangling, "no type reference dangles (%s)" % dangling[:3])

    # ---- 9. a variable's type names an aggregate that is really in the library
    #        Matched per token: the type `t28` must not count as the aggregate `t2`.
    def tokens(text):
        out = set()
        tok = ""
        for ch in text + " ":
            if ch.isalnum() or ch == "_":
                tok += ch
            else:
                if tok:
                    out.add(tok)
                tok = ""
        return out

    linked = [v for v in var_types if tokens(v) & set(types)]
    check(len(linked) > 0, "%d variable(s) typed by a trex aggregate" % len(linked))

    for line in written.splitlines():
        if line.startswith("LOCAL_"):
            print("  " + line)

    if failures:
        print("\n%d assertion(s) failed" % len(failures))
        sys.exit(1)
    print("\nnative local type verification passed")


if __name__ == "__main__":
    main()