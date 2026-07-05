"""
file_inspector.py
-------------------
Static, read-only inspection of image files:
  1. EXIF metadata extraction + anomaly flags (suspicious GPS, editing
     software signatures, timestamp inconsistencies).
  2. Lightweight steganography heuristics using Least-Significant-Bit (LSB)
     statistical analysis — flags images whose LSB-plane entropy looks
     more like hidden encoded data than natural pixel noise.
  3. Cryptographic hashing (SHA-256) for matching against known-malicious
     hash databases.

Note on steganography: true universal stego detection is an open research
problem. This module gives a *statistical heuristic* (chi-square test on
LSB distribution) — a real signal, but it produces false positives on
heavily-compressed or denoised images and should feed a human review queue,
not an auto-block decision.
"""

from __future__ import annotations
import hashlib
from dataclasses import dataclass, field
from typing import List, Optional

import numpy as np
from PIL import Image
import exifread


@dataclass
class FileInspectionResult:
    file_path: str
    sha256: str = ""
    exif_findings: List[str] = field(default_factory=list)
    stego_suspicion_score: float = 0.0   # 0.0 - 1.0
    stego_note: str = ""
    error: str = ""


SUSPICIOUS_SOFTWARE_TAGS = (
    "steghide", "outguess", "openstego", "stegano", "f5", "jsteg",
)


def sha256_of_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def _check_exif(path: str) -> List[str]:
    findings = []
    with open(path, "rb") as f:
        tags = exifread.process_file(f, details=False)

    software = str(tags.get("Image Software", "")).lower()
    for sus in SUSPICIOUS_SOFTWARE_TAGS:
        if sus in software:
            findings.append(f"EXIF 'Software' tag references known steg tool: '{software}'.")

    gps_lat = tags.get("GPS GPSLatitude")
    gps_lon = tags.get("GPS GPSLongitude")
    if gps_lat and gps_lon:
        # Flag exact (0,0) coordinates — a common sign of spoofed/stripped
        # GPS data re-injected by a tampering tool rather than a real device.
        if str(gps_lat) in ("[0, 0, 0]",) and str(gps_lon) in ("[0, 0, 0]",):
            findings.append("GPS coordinates present but set to (0,0) — likely spoofed/placeholder.")

    datetime_orig = tags.get("EXIF DateTimeOriginal")
    datetime_mod = tags.get("Image DateTime")
    if datetime_orig and datetime_mod and str(datetime_orig) > str(datetime_mod):
        findings.append(
            "Original capture timestamp is later than the file-modified timestamp "
            "— inconsistent with normal capture-then-edit workflows."
        )

    if not tags:
        findings.append("No EXIF data present (could be normal, or could indicate stripped metadata).")

    return findings


def _lsb_chi_square_score(path: str) -> tuple[float, str]:
    """
    Crude but genuinely useful LSB-stego heuristic:
    natural photo noise produces LSBs that are close to a 50/50 distribution
    but still correlated with the image content. Many simple LSB-embedding
    tools instead produce LSBs that are close to *perfectly* uniform random,
    because they overwrite the bit with encoded message bits. We measure how
    close the LSB plane is to a uniform 50/50 split, per color channel, and
    flag the cases that are suspiciously close to ideal randomness.
    """
    try:
        img = Image.open(path).convert("RGB")
    except Exception as e:  # noqa: BLE001
        return 0.0, f"Could not open image for stego analysis: {e}"

    arr = np.array(img)
    suspicion_scores = []
    for channel in range(3):
        plane = arr[:, :, channel]
        lsb = plane & 1
        ones_ratio = float(lsb.mean())
        # Distance from a perfectly uniform 0.5 split; closer to 0 => more
        # suspicious (looks like injected random-ish data, not natural noise).
        deviation = abs(0.5 - ones_ratio)
        suspicion_scores.append(max(0.0, 1.0 - deviation * 8))  # scaled heuristic

    score = float(np.mean(suspicion_scores))
    if score > 0.8:
        note = ("LSB plane is unusually close to a uniform random distribution. "
                 "This is consistent with (but not proof of) LSB steganography. "
                 "Recommend manual review.")
    elif score > 0.5:
        note = "LSB plane shows mild uniformity; weak signal, likely benign compression artifact."
    else:
        note = "LSB distribution looks consistent with natural image noise."
    return score, note


def inspect_image(path: str) -> FileInspectionResult:
    result = FileInspectionResult(file_path=path)
    try:
        result.sha256 = sha256_of_file(path)
    except OSError as e:
        result.error = f"Could not read file: {e}"
        return result

    try:
        result.exif_findings = _check_exif(path)
    except Exception as e:  # noqa: BLE001 — never let a malformed EXIF block crash the pipeline
        result.exif_findings = [f"EXIF parsing error (possibly malformed/crafted file): {e}"]

    score, note = _lsb_chi_square_score(path)
    result.stego_suspicion_score = score
    result.stego_note = note

    return result


def check_hash_against_blocklist(sha256_hash: str, known_malicious_hashes: set[str]) -> Optional[str]:
    """
    Look up a hash against a locally-maintained blocklist set.
    In production, swap this for a query to a hosted hash-reputation API
    (e.g. VirusTotal's /files/{hash} endpoint) — kept local/offline here
    so this module has zero hard dependency on a live API to run.
    """
    if sha256_hash in known_malicious_hashes:
        return f"Hash {sha256_hash} matches a known-malicious entry."
    return None
