#!/usr/bin/env python3
"""Package the plugin into a Hex-Rays plugin archive.

A plugin archive is a ZIP whose root holds `ida-plugin.json` next to the native binaries; HCLI and
the plugin repository indexer expect exactly that layout (see
https://docs.hex-rays.com/developer/publishing-plugins). One archive is produced per IDA minor:
the decompiler handshake (`init_hexrays_plugin()`) compares a compile-time magic against the
running IDA, so a binary built against one SDK tag does not load in another IDA minor. Each archive
therefore carries its own plugin name (`trexida-9-4`, ...) and pins `idaVersions` to that minor.

The archive is "fat": it holds one binary per platform next to a single `ida-plugin.json`, and
`entryPoint` names the bare plugin so IDA appends the extension for the platform it runs on
(https://docs.hex-rays.com/developer/publishing-plugins/concepts/plugin-packaging-and-format).
Only the platforms whose binary is passed are declared in the archived `platforms`.

    python scripts/package_plugin.py --ida-minor 9.4 --out dist/trexida-1.6.0-ida9.4.zip \\
        --binary build-win/trexida.dll --binary build-linux/trexida.so \\
        --binary build-macos/trexida.dylib [--tag v1.6.0]

The version is taken from src/trex/version.cpp, so the archive can never disagree with the plugin
it carries. Standard library only.
"""

import argparse
import json
import os
import re
import struct
import sys
import zipfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
METADATA = os.path.join(REPO, "ida-plugin.json")
VERSION_SRC = os.path.join(REPO, "src", "trex", "version.cpp")

ENTRY_POINT = "trexida"
VERSION_RE = re.compile(r'return\s+"(\d+\.\d+\.\d+)"\s*;')
# `\A..\Z` rather than `^..$`: with `re.match`, `$` also matches before a trailing newline, so
# "9.4\n" would pass and end up inside the plugin name and the archive file name.
IDA_MINOR_RE = re.compile(r"\A\d+\.\d+\Z")

# Archive file name -> the platform(s) its header says it serves. The macOS entry is resolved from
# the Mach-O header: the packaging spec names `_x86_64.dylib` / `_aarch64.dylib` for single-arch
# macOS binaries but says IDA does not support them yet, so the archive always carries
# `trexida.dylib` and the platform list reflects the slices it actually holds.
BINARY_NAMES = ("trexida.dll", "trexida.so", "trexida.dylib")
# The spec's platform values, in the order the archived metadata lists them.
PLATFORM_ORDER = ["windows-x86_64", "linux-x86_64", "macos-x86_64", "macos-aarch64"]

PE_MACHINE_X86_64 = 0x8664
ELF_MACHINE_X86_64 = 62
MACHO_CPU_X86_64 = 0x01000007
MACHO_CPU_ARM64 = 0x0100000C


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
    if not isinstance(platforms, list) or not platforms:
        fail("plugin.platforms is %r, expected a non-empty list" % (platforms,))
    unknown = [p for p in platforms if p not in PLATFORM_ORDER]
    if unknown:
        fail("plugin.platforms holds %r; the packaging spec allows %s"
             % (unknown, ", ".join(PLATFORM_ORDER)))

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


def pe_platforms(path):
    """Platform a PE image serves, from its header (catches a wrong or 32-bit binary)."""
    with open(path, "rb") as f:
        dos = f.read(0x40)
        if len(dos) < 0x40 or dos[:2] != b"MZ":
            fail("%s is not a PE image (no MZ header)" % path)
        pe_off = struct.unpack_from("<I", dos, 0x3C)[0]
        f.seek(pe_off)
        pe = f.read(6)
    if len(pe) < 6 or pe[:4] != b"PE\0\0":
        fail("%s has no PE signature" % path)
    machine = struct.unpack_from("<H", pe, 4)[0]
    if machine != PE_MACHINE_X86_64:
        fail("%s is a PE image for machine %#x, expected x86-64 (%#x)"
             % (path, machine, PE_MACHINE_X86_64))
    return ["windows-x86_64"]


def elf_platforms(path):
    """Platform an ELF image serves, from its header."""
    with open(path, "rb") as f:
        head = f.read(20)
    if len(head) < 20 or head[:4] != b"\x7fELF":
        fail("%s is not an ELF image" % path)
    if head[4] != 2:
        fail("%s is not a 64-bit ELF image" % path)
    if head[5] != 1:
        fail("%s is not a little-endian ELF image" % path)
    machine = struct.unpack_from("<H", head, 18)[0]
    if machine != ELF_MACHINE_X86_64:
        fail("%s is an ELF image for machine %d, expected x86-64 (%d)"
             % (path, machine, ELF_MACHINE_X86_64))
    return ["linux-x86_64"]


def macho_platforms(path):
    """Every platform the Mach-O file serves: one per slice, fat or thin."""
    with open(path, "rb") as f:
        head = f.read(8)
        if len(head) < 8:
            fail("%s is too short to be a Mach-O file" % path)
        magic_be = struct.unpack(">I", head[:4])[0]
        if magic_be in (0xCAFEBABE, 0xCAFEBABF):
            fat64 = magic_be == 0xCAFEBABF
            count = struct.unpack(">I", head[4:8])[0]
            if count == 0 or count > 16:
                fail("%s declares %d architecture(s) in its fat header" % (path, count))
            stride = 32 if fat64 else 20
            cpus = []
            for index in range(count):
                f.seek(8 + index * stride)
                blob = f.read(4)
                if len(blob) < 4:
                    fail("%s has a truncated fat header" % path)
                cpus.append(struct.unpack(">i", blob)[0])
        else:
            magic = struct.unpack("<I", head[:4])[0]
            if magic not in (0xFEEDFACE, 0xFEEDFACF):
                fail("%s is not a Mach-O file (magic %#x)" % (path, magic))
            cpus = [struct.unpack("<i", head[4:8])[0]]
    out = []
    for cpu in cpus:
        if cpu == MACHO_CPU_ARM64:
            platform = "macos-aarch64"
        elif cpu == MACHO_CPU_X86_64:
            platform = "macos-x86_64"
        else:
            fail("%s holds an unexpected Mach-O cputype %#x" % (path, cpu))
        if platform not in out:
            out.append(platform)
    return out


def collect_binaries(paths):
    """Map archive file name -> source path, rejecting anything the spec cannot install."""
    binaries = {}
    for path in paths:
        name = os.path.basename(path)
        if name not in BINARY_NAMES:
            fail("the binary must be named one of %s, got %r"
                 % (", ".join(BINARY_NAMES), name))
        if name in binaries:
            fail("%s was given twice" % name)
        if not os.path.exists(path):
            fail("%s does not exist" % path)
        binaries[name] = path
    return binaries


def platforms_for(binaries):
    """Platforms the archive covers, from each binary's own header."""
    present = set()
    for name, path in binaries.items():
        if name == "trexida.dll":
            present.update(pe_platforms(path))
        elif name == "trexida.so":
            present.update(elf_platforms(path))
        else:
            present.update(macho_platforms(path))
    return [p for p in PLATFORM_ORDER if p in present]


def build_metadata(data, version, ida_minor, platforms):
    plugin = dict(data["plugin"])
    # The plugin name becomes the install directory, so it may only hold ASCII letters, digits,
    # underscores and hyphens: the IDA minor's dot is written as a hyphen ("trexida-9-4").
    plugin["name"] = "%s-%s" % (ENTRY_POINT, ida_minor.replace(".", "-"))
    plugin["idaVersions"] = "==%s" % ida_minor
    plugin["version"] = version
    plugin["platforms"] = platforms
    out = dict(data)
    out["plugin"] = plugin
    return out


def write_archive(path, data, binaries):
    payload = (json.dumps(data, indent=2) + "\n").encode("utf-8")
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("ida-plugin.json", payload)
        for name in sorted(binaries):
            zf.write(binaries[name], name)


def verify(path, version, ida_minor, binaries, platforms):
    """Re-open the archive and check everything the plugin repository will look at."""
    with zipfile.ZipFile(path, "r") as zf:
        names = zf.namelist()
        expected = sorted(["ida-plugin.json"] + list(binaries))
        if sorted(names) != expected:
            fail("archive holds %r, expected %r" % (names, expected))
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
    if plugin.get("platforms") != platforms:
        fail("archived plugin.platforms is %r, expected %r" % (plugin.get("platforms"), platforms))


def main():
    ap = argparse.ArgumentParser(description="Package the plugin into a Hex-Rays plugin archive.")
    ap.add_argument("--binary", action="append", required=True, metavar="PATH",
                    help="plugin binary to ship; repeat for every platform "
                         "(trexida.dll / trexida.so / trexida.dylib)")
    ap.add_argument("--ida-minor", required=True, help="IDA minor the binaries were built against, e.g. 9.4")
    ap.add_argument("--out", required=True, help="path of the ZIP archive to write")
    ap.add_argument("--tag", default=None, help="release tag the archive is built for (vX.Y.Z)")
    args = ap.parse_args()

    if not IDA_MINOR_RE.match(args.ida_minor):
        fail("--ida-minor %r is not a major.minor version" % args.ida_minor)

    binaries = collect_binaries(args.binary)
    platforms = platforms_for(binaries)

    data = read_metadata()
    version = read_version()
    # The archive always carries the version.cpp value, but the repository indexer reads the
    # committed metadata for discovery: a bump that leaves this file behind would publish a stale
    # version to the index.
    root_version = data["plugin"].get("version")
    if root_version != version:
        fail("%s declares plugin.version %r but %s says %r; keep them in step"
             % (METADATA, root_version, VERSION_SRC, version))
    # Every platform we ship must be declared in the committed metadata, otherwise the repository
    # would advertise an archive the indexer does not expect.
    missing = [p for p in platforms if p not in data["plugin"]["platforms"]]
    if missing:
        fail("%s does not declare platform(s) %s that this archive ships"
             % (METADATA, ", ".join(missing)))

    if args.tag is not None:
        check_tag(args.tag, version)

    metadata = build_metadata(data, version, args.ida_minor, platforms)
    write_archive(args.out, metadata, binaries)
    verify(args.out, version, args.ida_minor, binaries, platforms)
    print(args.out)


if __name__ == "__main__":
    main()
