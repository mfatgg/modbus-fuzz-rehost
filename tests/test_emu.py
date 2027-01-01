"""Core logic: the oracles see exactly the planted and published bugs."""

import ctypes
import struct
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "harness"))

from classify import classify  # noqa: E402
from dictionary import compare_constants, entries  # noqa: E402
from emu import Result, Target, load_image, parse_nm  # noqa: E402
from report import Run, public_view, table  # noqa: E402
from seeds import adu, seeds  # noqa: E402

VARIANTS = ("known", "current", "planted")

# Published CVEs, fixed upstream in v1.24.0.
CVE_54410 = struct.pack(">HHHBB", 1, 0, 255, 1, 3) + bytes(253)
CVE_71254 = adu(struct.pack(">BB", 20, 35 * 7) + struct.pack(">BHHH", 6, 1, 0, 124) * 35)
# Our own planted bugs.
PLANTED = {
    "planted-1-register-off-by-one": adu(struct.pack(">BHHBH", 16, 128, 1, 2, 7)),
    "planted-2-magic-command": adu(struct.pack(">BHH", 6, 0x42, 0xA55A)),
    "planted-3-unlock-table": adu(struct.pack(">BHH", 5, 7, 0xFF00))
    + adu(struct.pack(">BBBHHH", 20, 7, 6, 9, 30, 1)),
}


@pytest.fixture(scope="module")
def targets():
    return {(v, o): Target(load_image(ROOT / "build" / v), o)
            for v in VARIANTS for o in (True, False)}


@pytest.mark.parametrize("variant", VARIANTS)
def test_valid_requests_are_clean(targets, variant):
    for name, data in seeds().items():
        assert not targets[variant, True].run(data).failed, name


def test_published_cves_fail_on_old_release_only(targets):
    assert classify(targets["known", True].run(CVE_54410)) == "CVE-2026-54410"
    assert classify(targets["known", True].run(CVE_71254)) == "CVE-2026-71254"
    for data in (CVE_54410, CVE_71254):
        assert not targets["current", True].run(data).failed


@pytest.mark.parametrize("label", PLANTED)
def test_planted_bugs_only_in_planted_build(targets, label):
    assert classify(targets["planted", True].run(PLANTED[label])) == label
    assert not targets["current", True].run(PLANTED[label]).failed


def test_silent_corruption_needs_the_oracles(targets):
    assert not targets["known", False].run(CVE_54410).failed
    assert not targets["planted", False].run(PLANTED["planted-1-register-off-by-one"]).failed


def test_third_planted_bug_needs_both_requests(targets):
    second = PLANTED["planted-3-unlock-table"][12:]
    assert not targets["planted", True].run(second).failed


def test_state_is_restored_between_inputs(targets):
    target = targets["planted", True]
    data = PLANTED["planted-3-unlock-table"]
    target.run(data[:12])
    assert not target.run(data[12:]).failed


def test_parse_nm():
    assert parse_nm("80000000 T _start\n         U x\n") == {"_start": 0x80000000}


def test_classify_clean_result():
    assert classify(Result()) is None


def test_current_findings_are_withheld_from_results():
    run = Run("current", "emu", 1, 60, first_hit={"secret detail fc=0x10": 3.0})
    text = table([public_view(run)])
    assert "secret" not in text and "withheld-1" in text


def test_table_counts_trials():
    runs = [Run("planted", "emu", 1, 60, 100, first_hit={"bug": 2.0}),
            Run("planted", "emu", 2, 60, 300)]
    assert "| planted | emu | 200 | bug | 1/2 | 2.0 |" in table(runs)


def test_compare_constants_finds_a_merged_wide_compare():
    text = """80000360:\tlui\ta5,0xa
80000362:\taddi\ta5,a5,1370 # a55a <x>
80000366:\tbne\ta1,a5,80000358 <f>
8000036a:\tli\ta4,99
"""
    assert compare_constants(text) == {0xA55A}
    assert entries({0xA55A, 7}) == 'c0007="\\x07"\nca55a="\\xa5\\x5a"\n'


def test_mutator_moves_a_whole_request_between_inputs():
    library = ctypes.CDLL(str(ROOT / "build" / "adu_mutator.so"))
    library.adu_splice.restype = ctypes.c_size_t
    a, b = seeds()["write_coil"], seeds()["read_file"]
    out = ctypes.create_string_buffer(1024)
    sizes = set()
    for seed in range(1, 50):
        size = library.adu_splice(a, len(a), b, len(b), out, 1024, seed)
        sizes.add(size)
        assert size <= 1024
    assert len(a) + len(b) in sizes


def test_asan_does_not_see_the_minimal_overflow_inside_the_struct(tmp_path):
    """The one-request CVE-2026-54410 input stays inside nmbs_t."""
    path = tmp_path / "input"
    path.write_bytes(CVE_54410)
    done = subprocess.run([ROOT / "build/known/host", path], capture_output=True)
    assert done.returncode == 0
