# Contributing

Thanks for considering a contribution. This project is intentionally scoped
to **application-layer, read-only defensive analysis** (email heuristics,
domain reputation lookups, sandboxed link rendering, static file/EXIF
inspection). Please keep contributions within that scope — see "Out of
scope" below.

## Reporting bugs / false positives

Open a GitHub Issue with:
- What module you ran (`email_analyzer`, `domain_reputation`, etc.)
- The command/function call you used (redact any real API keys, emails, or URLs)
- Expected vs. actual output
- For false positives/negatives on the heuristics: the specific finding
  category that misfired, and (if possible) a sanitized sample that
  reproduces it — use `sample_data/generate_sample_data.py` as a template
  for crafting synthetic, non-sensitive repro cases rather than pasting
  real email content.

## Submitting a pull request

1. Fork the repo, create a branch off `main` (`feature/short-description`)
2. Keep PRs focused — one logical change per PR
3. Add/update tests under `tests/` for any new heuristic or behavior change
4. Run the full suite before opening the PR:
   ```bash
   pip install -r requirements.txt
   pytest tests/ -v
   ```
5. Update `README.md` if you add a new module, CLI flag, or dependency
6. Open the PR against `main` with a clear description of *why*, not just *what*

## Coding standards

- Python 3.10+, type hints on public functions
- New heuristics should return `Finding(category, detail, weight)` objects
  (see `email_analyzer.py`) rather than opaque booleans — explainability
  is a project goal, not an afterthought
- No hardcoded credentials, ever — use `os.getenv()` and document the
  variable name in `.env.example`
- Prefer bounded, capped scoring (no single signal should be able to
  push a score to HIGH on its own) to keep false-positive rates manageable

## Out of scope for this repository

Kernel-mode drivers, raw process-memory introspection, API hooking
(`NtAllocateVirtualMemory`, etc.), and similar EDR-style capabilities are
intentionally not part of this project, because that code is equally
useful for building injection/evasion malware as for defending against
it. PRs adding this kind of capability will not be merged. If you're
building real-time endpoint telemetry, build on vendor-sanctioned,
documented interfaces (Windows ETW/Sysmon, Linux eBPF/Falco, macOS
EndpointSecurity) instead.

## Security issues

Do not open a public Issue for a security vulnerability in this tool
itself. Use GitHub's "Report a vulnerability" (Security Advisories) so
it can be triaged privately before any public disclosure.
