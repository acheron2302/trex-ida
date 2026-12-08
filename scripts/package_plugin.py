#!/usr/bin/env python3
"""Package the plugin into a Hex-Rays plugin archive.

A plugin archive is a ZIP whose root holds `ida-plugin.json` next to the native binary; HCLI and
the plugin repository indexer expect exactly that layout (see
https://docs.hex-rays.com/developer/publishing-plugins). One archive is produced per IDA minor:
the decompiler handshake (`init_hexrays_plugin()`) compares a compile-time magic against the
running IDA, so a DLL built against one SDK tag does not load in another IDA minor. Each archive
therefore carries its own plugin name (`trexida-9-4`, ...) and pins `idaVersions` to that minor.

    python scripts/package_plugin.py --dll build-msvc/trexida.dll --ida-minor 9.4 \
        --out dist/trexida-1.6.0-windows-x86_64-ida9.4.zip [--tag v1.6.0]

The version is taken from src/trex/version.cpp, so the archive can never disagree with the plugin
it carries. Standard library only.
"""

import argparse
import json
import os
import re
import sys
import zipfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
METADATA = os.path.join(REPO, "ida-plugin.json")
VERSION_SRC = os.path.join(REPO, "src", "trex", "version.cpp")

ENTRY_POINT = "trexida"
PLATFORMS = ["windows-x86_64"]
VERSION_RE = re.compile(r'return\s+"(\d+\.\d+\.\d+)"\s*;')
# `\A..\Z` rather than `^..$`: with `re.match`, `$` also matches before a trailing newline, so
# "9.4\n" would pass and end up inside the plugin name and the archive file name.
IDA_MINOR_RE = re.compile(r"\A\d+\.\d+\Z")


def fail(message):
    print("package_plugin: %s" % message, file=sys.stderr)
    sys.exit(1)


def read_metadata():
    if not os.path.exists(METADATA):
        fail("%s is missing" % METADATA)
    try:
        with open(METADATA, "r", encoding="utf-8") as f:
            data = json.load(f)
    except ValueError as exc:
        fail("%s is not valid JSON: %s" % (METADATA, exc))

    plugin = data.get("plugin")
    if not isinstance(plugin, dict):
        fail("%s has no 'plugin' object" % METADATA)

    entry = plugin.get("entryPoint")
    if entry != ENTRY_POINT:
        fail("plugin.entryPoint is %r, expected %r" % (entry, ENTRY_POINT))

    platforms = plugin.get("platforms")
    if platforms != PLATFORMS:
        fail("plugin.platforms is %r, expected %r" % (platforms, PLATFORMS))

    return data


def read_version():
    if not os.path.exists(VERSION_SRC):
        fail("%s is missing" % VERSION_SRC)
    with open(VERSION_SRC, "r", encoding="utf-8") as f:
        text = f.read()
    m = VERSION_RE.search(text)
    if m is None:
        fail("%s does not contain a `return \"x.y.z\";` version" % VERSION_SRC)
    return m.group(1)


def check_tag(tag, version):
    if tag in (version, "v" + version):
        return
    fail("--tag %r does not match the plugin version %r (expected %r or %r)"
         % (tag, version, version, "v" + version))


def build_metadata(data, version, ida_minor):
    plugin = dict(data["plugin"])
    # The plugin name becomes the install directory, so it may only hold ASCII letters, digits,
    # underscores and hyphens: the IDA minor's dot is written as a hyphen ("trexida-9-4").
    plugin["name"] = "%s-%s" % (ENTRY_POINT, ida_minor.replace(".", "-"))
    plugin["idaVersions"] = "==%s" % ida_minor
    plugin["version"] = version
    out = dict(data)
    out["plugin"] = plugin
    return out


def write_archive(path, data, dll):
    payload = (json.dumps(data, indent=2) + "\n").encode("utf-8")
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("ida-plugin.json", payload)
        zf.write(dll, "trexida.dll")


def verify(path, version, ida_minor):
    """Re-open the archive and check everything the plugin repository will look at."""
    with zipfile.ZipFile(path, "r") as zf:
        names = zf.namelist()
        if sorted(names) != ["ida-plugin.json", "trexida.dll"]:
            fail("archive holds %r, expected ['ida-plugin.json', 'trexida.dll']" % (names,))
        for name in names:
            if "/" in name or "\\" in name:
                fail("%s is not at the archive root" % name)
        with zf.open("ida-plugin.json") as f:
            data = json.loads(f.read().decode("utf-8"))

    plugin = data.get("plugin", {})
    expected_name = "%s-%s" % (ENTRY_POINT, ida_minor.replace(".", "-"))
    if plugin.get("name") != expected_name:
        fail("archived plugin.name is %r" % plugin.get("name"))
    if plugin.get("idaVersions") != "==%s" % ida_minor:
        fail("archived plugin.idaVersions is %r" % plugin.get("idaVersions"))
    if plugin.get("version") != version:
        fail("archived plugin.version is %r" % plugin.get("version"))
    if plugin.get("entryPoint") != ENTRY_POINT:
        fail("archived plugin.entryPoint is %r" % plugin.get("entryPoint"))
    if plugin.get("platforms") != PLATFORMS:
        fail("archived plugin.platforms is %r" % plugin.get("platforms"))


def main():
    ap = argparse.ArgumentParser(description="Package the plugin into a Hex-Rays plugin archive.")
    ap.add_argument("--dll", required=True, help="path to the built trexida.dll")
    ap.add_argument("--ida-minor", required=True, help="IDA minor the DLL was built against, e.g. 9.4")
    ap.add_argument("--out", required=True, help="path of the ZIP archive to write")
    ap.add_argument("--tag", default=None, help="release tag the archive is built for (vX.Y.Z)")
    args = ap.parse_args()

    if not IDA_MINOR_RE.match(args.ida_minor):
        fail("--ida-minor %r is not a major.minor version" % args.ida_minor)

    if not os.path.exists(args.dll):
        fail("%s does not exist" % args.dll)
    if os.path.basename(args.dll).lower() != "trexida.dll":
        fail("the binary must be named trexida.dll, got %r" % os.path.basename(args.dll))

    data = read_metadata()
    version = read_version()
    # The archive always carries the version.cpp value, but the repository indexer reads the
    # committed metadata for discovery: a bump that leaves this file behind would publish a stale
    # version to the index.
    root_version = data["plugin"].get("version")
    if root_version != version:
        fail("%s declares plugin.version %r but %s says %r; keep them in step"
             % (METADATA, root_version, VERSION_SRC, version))
    if args.tag is not None:
        check_tag(args.tag, version)

    metadata = build_metadata(data, version, args.ida_minor)
    write_archive(args.out, metadata, args.dll)
    verify(args.out, version, args.ida_minor)
    print(args.out)


if __name__ == "__main__":
    main()
