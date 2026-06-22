"""
email_analyzer.py
------------------
Heuristic scoring for Business Email Compromise (BEC) / phishing
indicators, split into two passes:

  - analyze_headers(): sender spoofing, lookalike domains, Reply-To
    mismatches, trusted-domain comparisons.
  - analyze_body(): urgency language, financial-request phrasing,
    homoglyph (lookalike-character) detection in text.

merge_results() combines both into one 0-100 risk_score and a flat
list of explainable Finding objects. classify() buckets the score
into CLEAN / MEDIUM / HIGH for simple downstream routing.

This is rule-based on purpose: explainable, fast, no model file to
ship. Swap in a TF-Lite/ONNX classifier later by having it emit
Finding objects with its own category/weight and merging it in.
"""

from __future__ import annotations
import re
import unicodedata
from dataclasses import dataclass, field
from email.utils import parseaddr
from difflib import SequenceMatcher
from typing import List


@dataclass
class Finding:
    category: str
    detail: str
    weight: float  # contribution to the 0-100 risk score


@dataclass
class AnalysisResult:
    findings: List[Finding] = field(default_factory=list)


@dataclass
class MergedResult:
    findings: List[Finding] = field(default_factory=list)
    risk_score: float = 0.0


URGENCY_PHRASES = [
    "urgent", "immediately", "right away", "as soon as possible",
    "act now", "final notice", "will be suspended", "within 24 hours",
    "permanent account closure", "failure to respond",
]

FINANCIAL_REQUEST_PHRASES = [
    "wire transfer", "banking details", "gift card", "invoice payment",
    "update your banking", "confirm payment", "purchase order",
    "send funds", "routing number",
]

FREE_MAIL_DOMAINS = {"gmail.com", "outlook.com", "yahoo.com", "protonmail.com"}

# Latin lookalikes drawn from Cyrillic/Greek confusable blocks — used to
# catch homoglyph attacks (e.g. Cyrillic 'а' U+0430 standing in for 'a').
_CONFUSABLE_TO_LATIN = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ѕ": "s", "ј": "j", "ԍ": "g", "ԛ": "q",
}


def _has_homoglyphs(text: str) -> bool:
    """
    Returns True if the text mixes Latin characters with visually
    identical characters from another script (a common trick to defeat
    naive keyword/domain matching — e.g. "Plаce" with a Cyrillic 'а').
    """
    scripts_seen = set()
    for ch in text:
        if ch.isalpha():
            try:
                name = unicodedata.name(ch)
            except ValueError:
                continue
            if name.startswith("LATIN"):
                scripts_seen.add("LATIN")
            elif ch in _CONFUSABLE_TO_LATIN:
                scripts_seen.add("CONFUSABLE")
    return "LATIN" in scripts_seen and "CONFUSABLE" in scripts_seen


def _domain_lookalike(sender_domain: str, trusted_domains: List[str]):
    best_match, best_ratio = None, 0.0
    for trusted in trusted_domains:
        ratio = SequenceMatcher(None, sender_domain, trusted).ratio()
        if ratio > best_ratio:
            best_ratio, best_match = ratio, trusted
    is_lookalike = best_match is not None and 0.75 <= best_ratio < 1.0
    return is_lookalike, best_match, best_ratio


def analyze_headers(msg, trusted_domains: List[str] = None) -> AnalysisResult:
    """
    msg: an email.message.EmailMessage (e.g. from email.message_from_file).
    trusted_domains: domains the org considers legitimate (own domain,
    key vendors) — used for lookalike/spoofing comparisons.
    """
    trusted_domains = trusted_domains or []
    findings: List[Finding] = []

    from_header = msg.get("From", "")
    reply_to_header = msg.get("Reply-To", "")

    display_name, sender_email = parseaddr(from_header)
    sender_domain = sender_email.split("@")[-1].lower() if "@" in sender_email else ""

    if display_name and sender_domain in FREE_MAIL_DOMAINS:
        if any(w in display_name.lower() for w in ("inc", "corp", "official", "support", "team", "billing")):
            findings.append(Finding(
                "free_mail_corporate_name",
                f"Corporate-sounding display name '{display_name}' sent from free mail domain '{sender_domain}'.",
                15,
            ))

    if sender_domain and trusted_domains:
        is_lookalike, closest, ratio = _domain_lookalike(sender_domain, trusted_domains)
        if is_lookalike:
            findings.append(Finding(
                "lookalike_domain",
                f"Sender domain '{sender_domain}' closely resembles trusted domain "
                f"'{closest}' (similarity={ratio:.2f}) without matching exactly.",
                30,
            ))

    if reply_to_header:
        _, reply_email = parseaddr(reply_to_header)
        reply_domain = reply_email.split("@")[-1].lower() if "@" in reply_email else ""
        if reply_domain and sender_domain and reply_domain != sender_domain:
            findings.append(Finding(
                "reply_to_mismatch",
                f"Reply-To domain '{reply_domain}' differs from From domain '{sender_domain}'.",
                25,
            ))

    if sender_domain and _has_homoglyphs(sender_domain):
        findings.append(Finding(
            "homoglyph_domain",
            f"Sender domain '{sender_domain}' contains mixed-script lookalike characters.",
            30,
        ))

    return AnalysisResult(findings=findings)


def analyze_body(body: str) -> AnalysisResult:
    findings: List[Finding] = []
    text = re.sub(r"\s+", " ", body or "").strip().lower()

    urgency_hits = [p for p in URGENCY_PHRASES if p in text]
    if urgency_hits:
        findings.append(Finding(
            "urgency",
            f"Urgency/pressure language detected: {urgency_hits}",
            min(20, 5 * len(urgency_hits)),
        ))

    financial_hits = [p for p in FINANCIAL_REQUEST_PHRASES if p in text]
    if financial_hits:
        findings.append(Finding(
            "financial_request",
            f"Financial action request detected: {financial_hits}",
            min(25, 8 * len(financial_hits)),
        ))

    if _has_homoglyphs(body or ""):
        findings.append(Finding(
            "homoglyph_text",
            "Body text mixes Latin characters with visually identical characters from another script.",
            15,
        ))

    return findings and AnalysisResult(findings=findings) or AnalysisResult(findings=[])


def merge_results(*results: AnalysisResult) -> MergedResult:
    all_findings: List[Finding] = []
    for r in results:
        all_findings.extend(r.findings)
    total = min(100.0, sum(f.weight for f in all_findings))
    return MergedResult(findings=all_findings, risk_score=total)


def classify(risk_score: float) -> str:
    if risk_score < 10:
        return "CLEAN"
    if risk_score < 40:
        return "MEDIUM"
    return "HIGH"
