"""
exe_static_analysis.py
------------------------
STATIC analysis only — this module never executes, loads, or runs any
binary. It reads the PE (Portable Executable) file structure from disk
the same way `file`, `pefile`, or VirusTotal's static-analysis tab does.

Checks performed:
  1. Cryptographic hashing (SHA-256, MD5) for blocklist/allowlist lookups.
  2. Section entropy analysis — packed/encrypted sections (common in
     malware to evade signature scanning) have unusually high entropy
     compared to typical compiled code sections.
  3. Import table inspection — flags combinations of APIs that are
     disproportionately used by malware for process injection, credential
     theft, or anti-debugging, while being rare in ordinary applications.
  4. PE header sanity checks — flags structurally malformed headers, which
     legitimate compilers don't produce but some malware packers do.

This is the same class of analysis used by every mainstream AV/EDR vendor's
static engine and by VirusTotal's own static-analysis tab — it does not
provide any capability to construct, pack, or evade detection; it only
reads and reports on existing file structure.
"""

from __future__ import annotations
import hashlib
import math
from dataclasses import dataclass, field
from typing import List

import pefile


@dataclass
class PEAnalysisResult:
    file_path: str
    sha256: str = ""
    md5: str = ""
    is_valid_pe: bool = False
    findings: List[str] = field(default_factory=list)
    risk_score: float = 0.0
    error: str = ""


# APIs that are individually benign but, in combination, are heavily favored
# by malware for process injection / credential access / anti-analysis.
# This list is informational and well-documented in public AV research
# (e.g. MITRE ATT&CK technique references) — it is a detection signal list,
# not instructions for use.
SENSITIVE_IMPORT_GROUPS = {
    "process_injection": {
        "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
        "NtUnmapViewOfSection", "QueueUserAPC", "SetThreadContext",
    },
    "credential_access": {
        "CryptUnprotectData", "LsaRetrievePrivateData", "SamIConnect",
    },
    "anti_analysis": {
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "OutputDebugStringA",
        "NtQueryInformationProcess",
    },
    "persistence": {
        "RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA", "RegCreateKeyExW",
    },
}

HIGH_ENTROPY_THRESHOLD = 7.2  # bits/byte; typical compiled code sits ~5-6.5
ENTROPY_RISK_WEIGHT = 25
IMPORT_GROUP_RISK_WEIGHT = 15


def _file_hashes(path: str) -> tuple[str, str]:
    sha256, md5 = hashlib.sha256(), hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha256.update(chunk)
            md5.update(chunk)
    return sha256.hexdigest(), md5.hexdigest()


def _section_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    occurrences = [0] * 256
    for b in data:
        occurrences[b] += 1
    entropy = 0.0
    length = len(data)
    for count in occurrences:
        if count == 0:
            continue
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def analyze_pe(path: str) -> PEAnalysisResult:
    result = PEAnalysisResult(file_path=path)

    try:
        result.sha256, result.md5 = _file_hashes(path)
    except OSError as e:
        result.error = f"Could not read file: {e}"
        return result

    try:
        pe = pefile.PE(path, fast_load=True)
    except pefile.PEFormatError as e:
        result.error = f"Not a valid PE file or malformed header: {e}"
        return result

    result.is_valid_pe = True

    # --- Section entropy (packer / encryption detection) -------------------
    pe.parse_data_directories()
    high_entropy_sections = []
    for section in pe.sections:
        name = section.Name.decode(errors="ignore").strip("\x00")
        data = section.get_data()
        entropy = _section_entropy(data)
        if entropy >= HIGH_ENTROPY_THRESHOLD:
            high_entropy_sections.append((name, round(entropy, 2)))

    if high_entropy_sections:
        details = ", ".join(f"{n} ({e} bits/byte)" for n, e in high_entropy_sections)
        result.findings.append(
            f"High-entropy section(s) detected: {details}. "
            "Consistent with packed or encrypted code (common evasion technique), "
            "though also occurs in legitimate compressed resources."
        )
        result.risk_score += ENTROPY_RISK_WEIGHT

    # --- Import table inspection --------------------------------------------
    imported_names = set()
    try:
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    if imp.name:
                        imported_names.add(imp.name.decode(errors="ignore"))
    except AttributeError:
        pass  # no import table parsed under fast_load; acceptable for this heuristic pass

    for group_name, apis in SENSITIVE_IMPORT_GROUPS.items():
        matched = imported_names & apis
        if matched:
            result.findings.append(
                f"Imports associated with '{group_name}' technique category: {sorted(matched)}."
            )
            result.risk_score += IMPORT_GROUP_RISK_WEIGHT

    # --- Header sanity checks ------------------------------------------------
    if pe.FILE_HEADER.NumberOfSections == 0:
        result.findings.append("Zero sections declared — structurally abnormal for a compiled PE.")
        result.risk_score += 10

    if pe.OPTIONAL_HEADER.AddressOfEntryPoint == 0:
        result.findings.append("Entry point is 0 — unusual; some packers/droppers manipulate this.")
        result.risk_score += 10

    result.risk_score = min(100.0, result.risk_score)
    pe.close()
    return result
