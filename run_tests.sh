#!/usr/bin/env bash
# run_tests.sh
# One-command setup + test execution for the Phase 1 module.
# Usage: ./run_tests.sh
set -euo pipefail

cd "$(dirname "$0")"

echo "== Installing dependencies =="
pip install -q -r requirements.txt

echo "== Installing Playwright browser binary (needed for DOM sandbox tests) =="
python -m playwright install chromium --with-deps || \
    echo "WARNING: Playwright browser install failed/skipped (DOM sandbox tests will be limited)."

echo "== Generating synthetic sample data =="
python sample_data/generate_sample_data.py

echo "== Running test suite =="
pytest

echo "== Done =="
