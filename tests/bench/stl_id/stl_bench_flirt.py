"""FLIRT pattern filtering and signature construction for the STL benchmark."""

import os
import re

from stl_bench_common import BUILD, FLAIR, REF_NAMES, RESULTS, log, run_cmd


def _std_scope_pos(n, start):
    best = -1
    at = n.find("@std@@", start)
    while at >= 0:
        tail = n[at + 6:at + 10]
        ok = (len(tail) >= 4 and tail[0] in "QIUAE" and tail[1] == "E"
              and tail[2] in "ABG" and tail[3] == "A") or \
             (len(tail) >= 2 and tail[0] in "SCY" and tail[1] == "A")
        if ok:
            best = at
        at = n.find("@std@@", at + 6)
    return best


def _parse_stl_cm(name):
    """Minimal port of parse_stl_name's (container, member) for FLIRT collision triage."""
    n = name
    for prefix in ("j_", "__imp_"):
        if n.startswith(prefix):
            n = n[len(prefix):]
    if not n.startswith("?"):
        m = re.match(r"std::([^<:]+)(?:<[^>]*>)?::([^<(]+)", n)
        if not m:
            return None
        return (m.group(1), m.group(2))
    if n.startswith("??0"):
        member, pos = "ctor", 3
    elif n.startswith("??1"):
        member, pos = "dtor", 3
    elif n.startswith("??2"):
        member, pos = "operator new", 3
    elif n.startswith("??3"):
        member, pos = "operator delete", 3
    elif n.startswith("??4"):
        member, pos = "operator=", 3
    elif n.startswith("??$"):
        at = n.find("@", 3)
        if at < 0:
            return None
        member, pos = n[3:at], at + 1
    elif n.startswith("??"):
        if len(n) < 4:
            return None
        member, pos = "operator" + n[2], 4
    else:
        at = n.find("@", 1)
        if at < 0:
            return None
        member, pos = n[1:at], at + 1
    std_at = _std_scope_pos(n, 1)
    if std_at < 0:
        return None
    if n.startswith("?$", pos):
        end = n.find("@", pos + 2)
        if end < 0 or end <= pos + 2:
            return None
        container = n[pos + 2:end]
    elif n.startswith("??$"):
        class_at = n.find("@?$", pos)
        if 0 <= class_at < std_at:
            end = n.find("@", class_at + 3)
            if end < 0 or end >= std_at:
                return None
            container = n[class_at + 3:end]
        else:
            container = ""
    else:
        end = n.find("@", pos)
        if end < 0 or end == pos:
            return None
        container = n[pos:end]
        if not re.match(r"^[A-Za-z_$?@][A-Za-z0-9_$?@]*$", container):
            return None
        if re.match(r"^[0-9]", container) or any(c in container for c in "?$"):
            container = ""  # free function template / function in namespace std
        elif container == "std":
            container = ""
    return (container, member)


def _parse_exc_groups(path):
    groups = []
    current = []
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for raw in handle:
            line = raw.strip()
            if not line:
                if current:
                    groups.append(current)
                    current = []
                continue
            if line.startswith(";"):
                continue
            if "\t" in raw:
                name = raw.split("\t", 1)[0].strip().lstrip("+-").strip()
                if name:
                    current.append(name)
    if current:
        groups.append(current)
    return groups


def _pat_primary_name(line):
    m = re.search(r":0000@?\s+(\S+)", line)
    if not m:
        return None
    return m.group(1).split(":", 1)[0]


def build_flirt_sig():
    pcf = os.path.join(FLAIR, "pcf.exe")
    sigmake = os.path.join(FLAIR, "sigmake.exe")
    if not (os.path.exists(pcf) and os.path.exists(sigmake)):
        log("FLAIR not found under %s; skipping FLIRT signature" % FLAIR)
        return None
    pat = os.path.join(RESULTS, "stl_ref.pat")
    sig = os.path.join(RESULTS, "stl_ref.sig")
    exc = os.path.join(RESULTS, "stl_ref.exc")
    for path in (pat, sig, exc):
        if os.path.exists(path):
            os.remove(path)
    for name in REF_NAMES:
        obj = os.path.join(BUILD, name + ".obj")
        if not os.path.exists(obj):
            log("reference object missing: %s" % obj)
            continue
        res = run_cmd([pcf, "-a", obj, pat], cwd=RESULTS, timeout=300)
        if res.returncode != 0:
            log("pcf failed on %s: %s" % (name, (res.stderr or res.stdout)[-500:]))
    if not os.path.exists(pat):
        log("pcf produced no pattern file; continuing without FLIRT")
        return None
    with open(pat, "r", encoding="utf-8", errors="replace") as handle:
        raw_lines = handle.read().splitlines()
    kept_lines = []
    for line in raw_lines:
        primary = _pat_primary_name(line)
        if primary is None:
            kept_lines.append(line)
            continue
        # Reference wrappers (`ref_*`), their lambdas and CRT helpers pulled in from the headers
        # are not standard-library functions; matching them would name user wrappers with the
        # corpus scaffolding names.
        if not primary.startswith("?") or "ref_" in primary:
            continue
        kept_lines.append(line)
    if not kept_lines:
        log("FLIRT pattern filter dropped every line; continuing without FLIRT")
        return None
    log("FLIRT pattern filter: kept %d of %d line(s)" % (len(kept_lines), len(raw_lines)))
    with open(pat, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(kept_lines) + "\n")
    for attempt in range(4):
        if os.path.exists(exc):
            os.remove(exc)
        res = run_cmd([sigmake, "-ntrex_stl_ref", "-T1", "-K", pat, sig],
                      cwd=RESULTS, timeout=300)
        if os.path.exists(sig):
            break
        if not os.path.exists(exc):
            log("sigmake failed: %s" % (res.stdout + res.stderr)[-1000:])
            return None
        groups = _parse_exc_groups(exc)
        if not groups:
            log("sigmake failed with an unreadable collision file")
            return None
        with open(pat, "r", encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
        primary = {}
        for idx, line in enumerate(lines):
            name = _pat_primary_name(line)
            if name:
                primary.setdefault(name, idx)
        drop_lines = set()
        kept = 0
        for group in groups:
            parsed = [_parse_stl_cm(n) for n in group]
            same = (all(p is not None for p in parsed)
                    and len(set(parsed)) == 1)
            if same:
                kept += 1
                for other in group[1:]:
                    if other in primary:
                        drop_lines.add(primary[other])
            else:
                for member in group:
                    if member in primary:
                        drop_lines.add(primary[member])
        if not drop_lines:
            log("sigmake collisions: %d group(s), none resolvable" % len(groups))
            return None
        log("sigmake collisions: %d group(s), kept %d representative(s), dropped %d line(s)"
            % (len(groups), kept, len(drop_lines)))
        keep = [line for idx, line in enumerate(lines) if idx not in drop_lines]
        with open(pat, "w", encoding="utf-8", newline="\n") as handle:
            handle.write("\n".join(keep) + "\n")
    if not os.path.exists(sig):
        log("sigmake failed: collisions unresolved after retries")
        return None
    if os.path.exists(exc):
        os.remove(exc)
    log("FLIRT signature: %s" % sig)
    return sig
