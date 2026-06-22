"""
test_domain_reputation.py
----------------------------
Tests the aggregation/parsing logic using `unittest.mock` to stand in for
the real VirusTotal / Safe Browsing / PhishTank HTTP calls. This means the
test suite runs fully offline, deterministically, and without needing real
API keys or making any real network requests.
"""
import os
import sys
from unittest.mock import patch, MagicMock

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
import domain_reputation as dr  # noqa: E402


def test_check_safe_browsing_no_key_skips_gracefully():
    result = dr.check_safe_browsing("https://example.com", api_key=None)
    assert result.is_malicious is False
    assert "skipped" in result.detail.lower()


@patch("domain_reputation.requests.post")
def test_check_safe_browsing_flags_match(mock_post):
    mock_resp = MagicMock()
    mock_resp.json.return_value = {"matches": [{"threatType": "SOCIAL_ENGINEERING"}]}
    mock_resp.raise_for_status.return_value = None
    mock_post.return_value = mock_resp

    result = dr.check_safe_browsing("https://fake-phish.example", api_key="fake-key")
    assert result.is_malicious is True
    assert "SOCIAL_ENGINEERING" in result.detail


@patch("domain_reputation.requests.post")
def test_check_phishtank_verified_phish(mock_post):
    mock_resp = MagicMock()
    mock_resp.json.return_value = {"results": {"in_database": True, "valid": True}}
    mock_resp.raise_for_status.return_value = None
    mock_post.return_value = mock_resp

    result = dr.check_phishtank("https://fake-phish.example")
    assert result.is_malicious is True


def test_aggregate_verdict_rejects_malformed_url():
    verdict = dr.aggregate_verdict("not-a-url")
    assert verdict["is_malicious"] is None
    assert "error" in verdict


@patch("domain_reputation.check_phishtank")
@patch("domain_reputation.check_virustotal")
@patch("domain_reputation.check_safe_browsing")
def test_aggregate_verdict_combines_sources(mock_sb, mock_vt, mock_pt):
    mock_sb.return_value = dr.ReputationVerdict("safe_browsing", False, "clean")
    mock_vt.return_value = dr.ReputationVerdict("virustotal", True, "3 engines flagged")
    mock_pt.return_value = dr.ReputationVerdict("phishtank", False, "not found")

    verdict = dr.aggregate_verdict("https://example.com/path")
    assert verdict["is_malicious"] is True
    assert verdict["flagged_by"] == ["virustotal"]
