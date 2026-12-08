"""IDA-side check for the native local types: does the type library hold the TRex aggregates?

Driven by tests/e2e/test_local_types.py with `idat -A -S verify_local_types.py`, after the
plugin ran "infer all" then "apply". Walks the local type library, prints one machine-parsable
line per aggregate and per member, and one line per variable that now carries an aggregate type.

    LOCAL_TYPE t1 struct size=12 nmembers=2
    LOCAL_MEMBER t1 field_0 off=0 size=64 gap=0 type=t1 *
    LOCAL_MEMBER t1 gap_field_8 off=64 size=8 gap=1 type=uint8_t[8]
    LOCAL_VAR <ea> <name> t1 *

`off` / `size` are the raw member bit offsets and sizes as IDA reports them. `<name>` is the
variable's saved name, or "-" when the plugin set the type without renaming the variable.
Exit code 0 = at least one trex aggregate is installed.
"""

import ida_auto
import ida_funcs
import ida_hexrays
import ida_typeinf
import idc

ida_auto.auto_wait()

til = ida_typeinf.get_idati()


def tinfo_named(name):
    tif = ida_typeinf.tinfo_t()
    if tif.get_named_type(til, name):
        return tif
    return None


def pointer_depth(tif):
    """How many pointer levels a type has (0 = not a pointer)."""
    depth = 0
    cur = tif
    while cur.is_ptr():
        depth += 1
        cur = cur.get_pointed_object()
    return depth


total_types = 0
double_ptr_ok = 0
double_ptr_bad = 0
for name in til.named_types():
    tif = tinfo_named(str(name))
    if tif is None or not tif.is_udt():
        continue
    kind = "union" if tif.is_union() else "struct"
    print("LOCAL_TYPE %s %s size=%d nmembers=%d"
          % (name, kind, tif.get_size(), tif.get_udt_nmembers()))
    total_types += 1
    for udm in tif.iter_udt():
        printed = str(udm.type)
        print("LOCAL_MEMBER %s %s off=%d size=%d gap=%d type=%s"
              % (name, str(udm.name), udm.offset, udm.size,
                 1 if udm.is_gap() else 0, printed))
        # A member the printer spelled `T**` must be installed as a pointer to a pointer:
        # the write-back builds one pointer level at a time, and a single level would be
        # installed for a `T**`.
        if printed.endswith("**"):
            depth = pointer_depth(udm.type)
            if depth >= 2:
                double_ptr_ok += 1
            else:
                double_ptr_bad += 1
                print("LOCAL_DOUBLE_PTR_BAD %s %s type=%s depth=%d"
                      % (name, str(udm.name), printed, depth))
print("LOCAL_TYPE_TOTAL %d" % total_types)
print("LOCAL_DOUBLE_PTR %d ok, %d bad" % (double_ptr_ok, double_ptr_bad))

# Which variables now point at a trex aggregate?
#
# The plugin sets the type of a variable but never renames it, so the saved lvar info carries
# an empty name; print "-" for it so every line has the documented three fields.
#
# Only the aggregates count here: a variable whose type names one of them is the proof that
# the emitted types are actually used. Matching is per token, not per substring, so the type
# `t28` does not match an aggregate named `t2`.
aggregate_names = set()
for name in til.named_types():
    tif = tinfo_named(str(name))
    if tif is not None and tif.is_udt():
        aggregate_names.add(str(name))


def names_in(text):
    """The aggregate names that appear in `text` as whole tokens."""
    tokens = set()
    token = ""
    for ch in text + " ":
        if ch.isalnum() or ch == "_":
            token += ch
        else:
            if token:
                tokens.add(token)
            token = ""
    return tokens & aggregate_names


written = 0
qty = ida_funcs.get_func_qty()
for i in range(qty):
    fn = ida_funcs.getn_func(i)
    if fn is None:
        continue
    lvinf = ida_hexrays.lvar_uservec_t()
    if not ida_hexrays.restore_user_lvar_settings(lvinf, fn.start_ea):
        continue
    for entry in lvinf.lvvec:
        if entry.type.empty():
            continue
        printed = str(entry.type)
        if not names_in(printed):
            continue
        written += 1
        if written <= 8:
            print("LOCAL_VAR %X %s %s" % (fn.start_ea, str(entry.name) or "-", printed))
print("LOCAL_VAR_TOTAL %d" % written)

idc.qexit(0 if total_types > 0 else 1)
