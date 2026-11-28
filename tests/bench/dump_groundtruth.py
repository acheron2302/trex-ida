"""Dump recovered C++ layouts from IDA's PDB-derived type library.

Driven by tests/bench/run_bench.py:

    idat.exe -A -Sdump_groundtruth.py <debug.exe>

Required environment:
    TREXIDA_GT_OUT     path of the JSON file to write
Optional:
    TREXIDA_GT_FILTER  comma-separated substrings; a struct/union is emitted when its name
                       contains any of them

The output is the ground truth the benchmark scores against; it is never produced by trex.
Exit code 0 only when at least one filtered type was found, so an empty ground truth cannot be
mistaken for a perfect score.
"""

import json
import os
import sys

import ida_auto
import ida_typeinf
import idc

DEFAULT_FILTER = (
    "Hard,Inner,Nested,WithString,WithMap,WithVector,WithList,WithShared,Base,Derived,"
    "std::basic_string,std::_String_val,std::map<,std::_Tree,std::_Tree_node,std::_Tree_val,"
    "std::vector<,std::_Vector_val,std::list<,std::_List_node,std::_List_val,"
    "std::shared_ptr<,std::_Ref_count,std::optional<,std::_Optional"
)


def fail(message):
    sys.stderr.write("dump_groundtruth: %s\n" % message)
    idc.qexit(1)


def type_name(tif):
    """The TIL spelling of a type, with the same fallback the plan uses for anonymous types."""
    try:
        name = tif.get_type_name()
    except Exception:
        name = None
    if name:
        return str(name)
    try:
        return str(tif)
    except Exception:
        return ""


def main():
    out_path = os.environ.get("TREXIDA_GT_OUT", "")
    if not out_path:
        fail("TREXIDA_GT_OUT is not set")
        return

    substrings = [
        s.strip()
        for s in os.environ.get("TREXIDA_GT_FILTER", DEFAULT_FILTER).split(",")
        if s.strip()
    ]

    ida_auto.auto_wait()

    til = ida_typeinf.get_idati()
    types = {}

    def matches_filter(name):
        stripped = name
        for prefix in ("struct ", "class ", "union "):
            if stripped.startswith(prefix):
                stripped = stripped[len(prefix):]
                break
        return any(s in stripped for s in substrings)

    def emit_type(tif, name, depth):
        """Record one UDT and recursively record the UDTs its fields expose.

        `named_types()` lists some MSVC template specializations under their short spellings
        (`std::map<int,Inner>`) while field types carry the canonical spelling
        (`std::map<int,Inner,std::less<int>,...>`). Resolving the field's own `tinfo_t` fills that
        gap without inventing layouts: every emitted record comes from IDA's type information.
        """
        if depth > 8 or not name or name in types or not tif.is_udt():
            return
        if not matches_filter(name):
            return
        kind = "union" if tif.is_union() else "struct"
        fields = []
        nested = []
        for member in tif.iter_udt():
            mtype = member.type
            size = mtype.get_size()
            if size is None or size < 0:
                size = 0
            field = {
                "name": str(member.name),
                "offset": int(member.offset) // 8,
                "size": int(size),
                "type": type_name(mtype),
                "is_ptr": bool(mtype.is_ptr()),
                "target": "",
                "is_array": bool(mtype.is_array()),
                "elem_size": 0,
                "count": 0,
            }
            if field["is_ptr"]:
                try:
                    pointee = mtype.get_pointed_object()
                    field["target"] = type_name(pointee)
                except Exception:
                    field["target"] = ""
            if field["is_array"]:
                try:
                    element = mtype.get_array_element()
                    elem_size = int(element.get_size())
                    if elem_size > 0:
                        field["elem_size"] = elem_size
                        field["count"] = int(field["size"]) // elem_size
                except Exception:
                    pass
            fields.append(field)
            if mtype.is_udt():
                nested.append((mtype, field["type"]))
        types[name] = {
            "kind": kind,
            "size": int(tif.get_size()),
            "fields": fields,
        }
        for nested_type, nested_name in nested:
            emit_type(nested_type, nested_name, depth + 1)

    for raw_name in til.named_types():
        name = str(raw_name)
        if not name:
            continue
        tif = ida_typeinf.tinfo_t()
        if not tif.get_named_type(til, name):
            continue
        emit_type(tif, type_name(tif) or name, 0)

    payload = {"types": types}
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)

    sys.stderr.write("dump_groundtruth: %d type(s) -> %s\n" % (len(types), out_path))
    if not types:
        sys.stderr.write("dump_groundtruth: no type matched filter %s\n" % (",".join(substrings)))
        idc.qexit(1)
        return
    idc.qexit(0)


try:
    main()
except Exception as exc:  # IDA scripts must not leave a half-written database behind.
    try:
        out_path = os.environ.get("TREXIDA_GT_OUT", "")
        if out_path:
            with open(out_path, "w", encoding="utf-8") as handle:
                json.dump({"types": {}}, handle)
    except Exception:
        pass
    sys.stderr.write("dump_groundtruth: %s\n" % exc)
    idc.qexit(1)
