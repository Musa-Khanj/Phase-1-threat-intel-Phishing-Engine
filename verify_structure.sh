#!/usr/bin/env bash
# verify_structure.sh
# Run this from inside the project folder BEFORE running pytest.
# It checks the exact layout the tests require and tells you in plain
# English what's wrong, instead of a Python stack trace.

set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
echo "Checking project at: $HERE"
echo ""

ok=1

check_file() {
    if [ -f "$HERE/$1" ]; then
        echo "  [OK]   $1"
    else
        echo "  [MISSING] $1"
        ok=0
    fi
}

check_dir() {
    if [ -d "$HERE/$1" ]; then
        echo "  [OK]   $1/"
    else
        echo "  [MISSING] $1/"
        ok=0
    fi
}

echo "Top-level files:"
check_file "main.py"
check_file "email_analyzer.py"
check_file "domain_reputation.py"
check_file "dom_sandbox.py"
check_file "file_inspector.py"
check_file "exe_static_analysis.py"
check_file "requirements.txt"
check_file "pytest.ini"

echo ""
echo "Directories:"
check_dir "tests"
check_dir "sample_data"

echo ""
echo "Test files (must be INSIDE tests/, not at top level):"
for f in test_email_analyzer.py test_file_inspector.py test_domain_reputation.py test_exe_static_analysis.py; do
    if [ -f "$HERE/tests/$f" ]; then
        echo "  [OK]   tests/$f"
    elif [ -f "$HERE/$f" ]; then
        echo "  [WRONG LOCATION] $f is at the top level, should be inside tests/"
        ok=0
    else
        echo "  [MISSING] $f (not found anywhere)"
        ok=0
    fi
done

echo ""
echo "Phase 2 additions (API + dashboard + watcher):"
check_dir "api"
check_file "api/app.py"
check_file "api/db.py"
check_file "api/auth.py"
check_file "api/schemas.py"
check_file "static/index.html"
check_file "watcher/fanotify_watcher.py"

echo ""
if [ "$ok" -eq 1 ]; then
    echo "Structure looks correct. Safe to run:"
    echo "  python sample_data/generate_sample_data.py"
    echo "  pytest -v"
else
    echo "Structure is broken (see MISSING/WRONG LOCATION lines above)."
    echo "Recommended fix: delete this folder entirely and re-extract the zip fresh:"
    echo "  cd .."
    echo "  rm -rf $(basename "$HERE")"
    echo "  unzip /path/to/threat_intel_phase1.zip"
fi
