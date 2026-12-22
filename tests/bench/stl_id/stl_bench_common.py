"""Shared paths, logging and command helper for the STL identification benchmark."""

import os
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
GEN = os.path.join(HERE, "gen")
BUILD = os.path.join(GEN, "build")
RESULTS = os.path.join(HERE, "results")

IDA = os.environ.get("IDADIR", r"D:\tools\IDA 9.5")
IDAT = os.path.join(IDA, "idat.exe")
FLAIR = os.path.join(IDA, "tools", "flair")
DRIVE = os.path.join(REPO, "tests", "bench", "stackagg", "drive.py")
STL_PROBE = os.path.join(REPO, "tests", "bench", "stl_probe")
STACKAGG_BUILD = os.path.join(REPO, "tests", "bench", "stackagg", "build")

REF_NAMES = ["ref_od", "ref_od_ob2", "ref_o1"]
PROBE_VARIANTS = ["od", "od_ob2", "o1", "o2", "o2_ob3"]


def log(message):
    print("[stl-id] %s" % message, flush=True)


def run_cmd(cmd, cwd=None, env=None, timeout=1800):
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True,
                          timeout=timeout)
