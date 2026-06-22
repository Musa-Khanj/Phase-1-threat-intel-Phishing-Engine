"""
test_exe_static_analysis.py
------------------------------
Unit tests for the pure helper functions (entropy, hashing) that don't
require a real PE binary. Full end-to-end PE parsing (analyze_pe) is
tested separately against a known-benign Windows system binary, and is
skipped automatically on non-Windows test runners since no real .exe is
available there. We deliberately do NOT bundle any executable file
(benign or otherwise) with this repo.
"""
import math
import os
import platform

import pytest

import sys
THIS_DIR = os.path.dirname(os.path.abspath(__file__))

def _find_project_root(start, markers=("main.py", "sample_data")):
    """Walk upward from this test file until we find the project root
    (identified by main.py + sample_data/ both being present). This makes
    the tests work whether they live in tests/, the project root, or any
    other depth -- robust to copy/move mistakes during file transfer."""
    cur = start
    for _ in range(6):
        if all(os.path.exists(os.path.join(cur, m)) for m in markers):
            return cur
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    raise RuntimeError(
        f"Could not locate project root (looked for {markers}) starting from {start}"
    )

PROJECT_ROOT = _find_project_root(THIS_DIR)
sys.path.insert(0, PROJECT_ROOT)
import exe_static_analysis as esa  # noqa: E402


def test_entropy_of_all_zero_bytes_is_zero():
    assert esa._section_entropy(bytes([0] * 500)) == 0.0


def test_entropy_of_uniform_random_bytes_is_near_max():
    import random
    random.seed(0)
    data = bytes(random.randint(0, 255) for _ in range(4096))
    entropy = esa._section_entropy(data)
    assert entropy > 7.5  # close to the theoretical max of 8.0 bits/byte


def test_entropy_monotonic_relationship():
    low = bytes([1, 1, 1, 1] * 100)
    medium = bytes((i % 16) for i in range(400))
    high = bytes((i * 37 + 5) % 256 for i in range(400))
    e_low = esa._section_entropy(low)
    e_med = esa._section_entropy(medium)
    e_high = esa._section_entropy(high)
    assert e_low < e_med < e_high


def test_file_hashes_match_known_vectors(tmp_path):
    f = tmp_path / "hello.bin"
    f.write_bytes(b"hello world")
    sha256, md5 = esa._file_hashes(str(f))
    # Known SHA-256/MD5 of the literal bytes b"hello world"
    assert sha256 == "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
    assert md5 == "5eb63bbbe01eeed093cb22bb8f5acdc3"


@pytest.mark.skipif(platform.system() != "Windows", reason="Requires a real Windows PE binary")
def test_analyze_real_system_dll_is_valid_pe():
    # Uses a benign, ubiquitous OS-provided DLL already on disk -- never a
    # bundled or downloaded binary -- purely to confirm the parser handles
    # a real-world PE without throwing.
    candidate = r"C:\Windows\System32\kernel32.dll"
    if not os.path.exists(candidate):
        pytest.skip("kernel32.dll not found on this system")
    result = esa.analyze_pe(candidate)
    assert result.is_valid_pe is True
    assert result.error == ""
