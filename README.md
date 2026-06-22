# Phase 1 — Threat Intelligence & Phishing Engine

A defensive, read-only analysis toolkit covering the parts of "Phase 1"
that are safe and appropriate to implement as application-layer code:

| Module | What it does |
|---|---|
| `email_analyzer.py` | NLP/heuristic scan of email headers + body for BEC/phishing indicators (urgency language, spoofed display names, lookalike domains, Reply-To mismatches, homoglyphs) |
| `domain_reputation.py` | Queries Google Safe Browsing, VirusTotal, and PhishTank to check if a URL/domain is known-malicious |
| `dom_sandbox.py` | Renders a suspicious URL in an isolated headless browser to detect credential-harvesting forms, without exposing a real user |
| `file_inspector.py` | EXIF metadata anomaly checks + a statistical (LSB-uniformity) steganography heuristic + SHA-256 hashing |
| `exe_static_analysis.py` | **Static-only** PE analysis: hashing, section entropy (packer detection), sensitive import-table inspection, header sanity checks |
| `main.py` | CLI that ties all of the above together |

## What this intentionally does NOT include

Phases 2–3 of the original spec (a kernel-mode driver, raw memory
introspection, API hooking for injection detection, EDR-style process
monitoring) are **not implemented here**. Building a real kernel driver
that walks process memory and hooks `NtAllocateVirtualMemory` etc. produces
code that is just as useful for building injection/evasion malware as for
defending against it, and isn't something that can be responsibly handed
over as a generic code sample. If you're building real EDR capability,
the legitimate path is to build on documented, vendor-sanctioned telemetry
(Windows ETW/Sysmon, Linux eBPF/Falco, macOS EndpointSecurity) rather than
a custom ring-0 driver — see "Real-world building blocks" below.

## Disclaimer

This software is provided for **educational, defensive security research,
and authorized testing purposes only**. It produces heuristic risk scores
(not certified verdicts) and can have false positives/negatives. You are
responsible for complying with the terms of use of any third-party APIs
this tool queries and with all applicable laws. See `LICENSE` for the
full disclaimer.

## Architecture

```
                 ┌─────────────────────────┐
                 │         main.py         │   CLI entry point
                 │  (orchestrator / router)│
                 └───────────┬─────────────┘
                              │
        ┌──────────┬─────────┼─────────┬──────────────┐
        │           │         │         │              │
        ▼           ▼         ▼         ▼              ▼
 email_analyzer  domain_   dom_sandbox file_inspector exe_static_
     .py        reputation    .py        .py        analysis.py
        │           .py        │         │              │
        │           │          │         │              │
   header/body   3rd-party  headless   EXIF +        PE section
   heuristics    threat-    browser    LSB stego      entropy +
   (BEC, homo-   intel APIs (Playwright) heuristic    import-table
    glyphs)      (VT, GSB,  isolated    + SHA-256     inspection
                 PhishTank) context     hashing       (static only)
```

All modules are independent, stateless, read-only analyzers. There is
no kernel-mode component and no user-mode "daemon" process in this
repo — each module is a plain function you call from `main.py`, a
script, or your own service. See "Out of scope" in `CONTRIBUTING.md`
for why no kernel driver is included.

## Prerequisites

- Python 3.10 or later, pip
- ~200MB free disk for the Playwright Chromium download (only needed for `dom_sandbox.py`)
- Optional, for live threat-intel lookups: free-tier API keys for
  Google Safe Browsing, VirusTotal, and/or PhishTank
- Tested on Linux and macOS; on Windows everything works except the
  PE-parsing tests in `test_exe_static_analysis.py`, which are
  Windows-only and skip elsewhere

## Install

```bash
git clone https://github.com/YOUR_USERNAME/YOUR_REPOSITORY_NAME.git
cd YOUR_REPOSITORY_NAME
python3 -m venv venv && source venv/bin/activate   # optional but recommended
pip install -r requirements.txt
python -m playwright install chromium   # only needed for dom_sandbox.py
cp .env.example .env   # then fill in your own API keys — never commit this file
```

## Run it

```bash
# Analyze a .eml file for BEC/phishing indicators
python main.py email path/to/message.eml --trusted-domain yourcompany.com

# Check a URL's reputation (and optionally render it in the sandbox)
python main.py url https://example.com --sandbox --screenshot out.png

# Inspect an image's EXIF data + run the steganography heuristic
python main.py image path/to/photo.jpg

# Run static analysis on an executable (never executes it)
python main.py exe path/to/sample.exe
```

API keys (optional — checks are skipped gracefully if absent):

```bash
export GOOGLE_SAFE_BROWSING_API_KEY=your_key
export VIRUSTOTAL_API_KEY=your_key
```

## Testing

```bash
./run_tests.sh
```

This will:
1. Install dependencies
2. Install the Playwright Chromium binary
3. Generate **synthetic** sample data (`sample_data/generate_sample_data.py`) —
   a fabricated clean email, a fabricated BEC-style email (fictional brand
   names), a flat low-entropy "clean" image, and a synthetic image with a
   uniform-random LSB plane (not a real stego payload, just a statistical
   pattern that exercises the detector)
4. Run the full `pytest` suite

No real malware samples, real phishing templates, or live API keys are
required — `test_domain_reputation.py` mocks all HTTP calls so the suite
runs fully offline and deterministically.

### Test coverage by module

- `test_email_analyzer.py` — clean vs. phishy email scoring, homoglyph detection
- `test_file_inspector.py` — LSB heuristic discrimination, hash determinism, blocklist matching
- `test_exe_static_analysis.py` — entropy math (zero/medium/high), known hash vectors; full PE-parsing test is Windows-only and skipped elsewhere since no binary is bundled
- `test_domain_reputation.py` — mocked API responses, malformed-URL handling, multi-source aggregation

## Real-world building blocks for Phases 2–3 (pointers, not code)

If you want to extend this into real endpoint monitoring later, look at:
- **Windows**: Event Tracing for Windows (ETW), Sysmon, Windows Filtering Platform
- **Linux**: eBPF (via `libbpf`/`bpftrace`), Falco
- **macOS**: EndpointSecurity framework

These give you process/file/network telemetry through documented,
signed, vendor-supported APIs instead of a hand-rolled kernel driver —
which is both safer to build and far more likely to actually pass driver
signing and enterprise security review.
