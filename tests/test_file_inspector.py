"""
test_file_inspector.py
-------------------------
Tests the LSB steganography heuristic and hashing logic against synthetic
images (NOT real steganographic payloads — see sample_data/generate_sample_data.py
for how the "stego-like" fixture is constructed).
"""
import os
import sys

import pytest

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
import file_inspector  # noqa: E402

SAMPLE_DIR = os.path.join(PROJECT_ROOT, "sample_data")


@pytest.fixture(scope="session", autouse=True)
def ensure_sample_data():
    if not os.path.exists(os.path.join(SAMPLE_DIR, "clean_image.png")):
        sys.path.insert(0, SAMPLE_DIR)
        import generate_sample_data
        generate_sample_data.write_clean_image()
        generate_sample_data.write_stego_like_image()


def test_clean_image_low_suspicion():
    score, _ = file_inspector._lsb_chi_square_score(os.path.join(SAMPLE_DIR, "clean_image.png"))
    assert score < 0.3


def test_stego_like_image_high_suspicion():
    score, note = file_inspector._lsb_chi_square_score(os.path.join(SAMPLE_DIR, "stego_image.png"))
    assert score > 0.7, f"score={score}, diagnostic note from file_inspector: {note}"


def test_sha256_is_deterministic_and_correct_length():
    path = os.path.join(SAMPLE_DIR, "clean_image.png")
    h1 = file_inspector.sha256_of_file(path)
    h2 = file_inspector.sha256_of_file(path)
    assert h1 == h2
    assert len(h1) == 64  # SHA-256 hex digest length


def test_hash_blocklist_match():
    known_bad = {"deadbeef" * 8}  # 64 hex chars
    assert file_inspector.check_hash_against_blocklist("deadbeef" * 8, known_bad) is not None
    assert file_inspector.check_hash_against_blocklist("cafebabe" * 8, known_bad) is None
