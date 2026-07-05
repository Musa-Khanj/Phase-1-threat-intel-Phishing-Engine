"""
domain_reputation.py
---------------------
Thin, defensive wrappers around public threat-intelligence APIs:
  - Google Safe Browsing (malware/phishing URL lookup)
  - VirusTotal (URL/domain reputation, community detections)
  - PhishTank (community-reported phishing URLs)

All functions here are READ-ONLY lookups against third-party APIs.
Nothing in this file fetches, renders, or executes the URL itself —
that happens (safely, in a sandboxed headless browser) in dom_sandbox.py.

You must supply your own API keys via environment variables:
  GOOGLE_SAFE_BROWSING_API_KEY
  VIRUSTOTAL_API_KEY
PhishTank's basic lookup endpoint does not require a key for low volume use.
"""

from __future__ import annotations
import os
import time
import requests
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse

SAFE_BROWSING_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/urls"
PHISHTANK_URL = "https://checkurl.phishtank.com/checkurl/"

REQUEST_TIMEOUT = 10  # seconds — never let a hung API call block the pipeline


@dataclass
class ReputationVerdict:
    source: str
    is_malicious: bool
    detail: str
    raw: Optional[dict] = None


def _domain_age_flag(url: str) -> Optional[str]:
    """
    Placeholder hook: in production you'd query a WHOIS/RDAP API here to
    flag domains registered in the last N days, a strong phishing signal.
    Left unimplemented to avoid bundling a specific paid WHOIS provider —
    swap in your provider of choice (e.g. WhoisXML, RDAP bootstrap).
    """
    return None


def check_safe_browsing(url: str, api_key: Optional[str] = None) -> ReputationVerdict:
    api_key = api_key or os.getenv("GOOGLE_SAFE_BROWSING_API_KEY")
    if not api_key:
        return ReputationVerdict("safe_browsing", False, "No API key configured; skipped.")

    payload = {
        "client": {"clientId": "threat-intel-phase1", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        resp = requests.post(
            f"{SAFE_BROWSING_URL}?key={api_key}", json=payload, timeout=REQUEST_TIMEOUT
        )
        resp.raise_for_status()
        data = resp.json()
        matches = data.get("matches", [])
        if matches:
            threat_types = ", ".join(m.get("threatType", "?") for m in matches)
            return ReputationVerdict("safe_browsing", True, f"Flagged for: {threat_types}", data)
        return ReputationVerdict("safe_browsing", False, "No match.", data)
    except requests.RequestException as e:
        return ReputationVerdict("safe_browsing", False, f"API error: {e}")


def check_virustotal(url: str, api_key: Optional[str] = None) -> ReputationVerdict:
    """
    VirusTotal v3 requires submitting the URL for analysis, then polling
    the analysis result. This does a submit + short poll cycle.
    """
    api_key = api_key or os.getenv("VIRUSTOTAL_API_KEY")
    if not api_key:
        return ReputationVerdict("virustotal", False, "No API key configured; skipped.")

    headers = {"x-apikey": api_key}
    try:
        submit = requests.post(
            VIRUSTOTAL_URL, headers=headers, data={"url": url}, timeout=REQUEST_TIMEOUT
        )
        submit.raise_for_status()
        analysis_id = submit.json()["data"]["id"]

        analysis_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
        for _ in range(3):  # short poll; in production use a job queue instead
            time.sleep(2)
            poll = requests.get(analysis_url, headers=headers, timeout=REQUEST_TIMEOUT)
            poll.raise_for_status()
            status = poll.json()["data"]["attributes"]["status"]
            if status == "completed":
                stats = poll.json()["data"]["attributes"]["stats"]
                malicious = stats.get("malicious", 0) + stats.get("suspicious", 0)
                return ReputationVerdict(
                    "virustotal",
                    malicious > 0,
                    f"{malicious} engines flagged this URL ({stats}).",
                    poll.json(),
                )
        return ReputationVerdict("virustotal", False, "Analysis still pending after poll window.")
    except (requests.RequestException, KeyError) as e:
        return ReputationVerdict("virustotal", False, f"API error: {e}")


def check_phishtank(url: str) -> ReputationVerdict:
    try:
        resp = requests.post(
            PHISHTANK_URL,
            data={"url": url, "format": "json"},
            timeout=REQUEST_TIMEOUT,
            headers={"User-Agent": "phishtank/threat-intel-phase1"},
        )
        resp.raise_for_status()
        data = resp.json()
        results = data.get("results", {})
        in_db = results.get("in_database", False)
        verified_phish = results.get("valid", False) if in_db else False
        return ReputationVerdict(
            "phishtank",
            bool(in_db and verified_phish),
            "Verified phishing entry." if verified_phish else "Not found or unverified.",
            data,
        )
    except requests.RequestException as e:
        return ReputationVerdict("phishtank", False, f"API error: {e}")


def aggregate_verdict(url: str) -> dict:
    """
    Run all configured checks and return a combined, explainable verdict.
    Designed to fail open on API errors (treat as "unknown", not "malicious")
    so a third-party outage never silently blocks legitimate mail/links —
    surface API errors to a human/analyst instead.
    """
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        return {"url": url, "error": "Invalid URL format.", "is_malicious": None}

    checks = [check_safe_browsing(url), check_virustotal(url), check_phishtank(url)]
    flagged_by = [c.source for c in checks if c.is_malicious]

    return {
        "url": url,
        "domain": parsed.netloc,
        "is_malicious": len(flagged_by) > 0,
        "flagged_by": flagged_by,
        "details": [c.__dict__ for c in checks],
    }
