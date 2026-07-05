"""
main.py
--------
Command-line entry point for Phase 1: High-Level Threat Intelligence &
Phishing Engine. Ties together email analysis, domain reputation lookups,
DOM sandboxing, image inspection, and static PE analysis into one report.

Usage examples:
    python main.py email path/to/message.eml --trusted-domain mycompany.com
    python main.py url https://example.com
    python main.py image path/to/photo.jpg
    python main.py exe path/to/sample.exe
"""

from __future__ import annotations
import argparse
import json
import sys
from email import message_from_file, policy

import email_analyzer
import domain_reputation
import dom_sandbox
import file_inspector
import exe_static_analysis


def cmd_email(args: argparse.Namespace) -> None:
    with open(args.path, "r", encoding="utf-8", errors="replace") as f:
        msg = message_from_file(f, policy=policy.default)

    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                body = part.get_content()
                break
    else:
        body = msg.get_content()

    header_result = email_analyzer.analyze_headers(msg, trusted_domains=args.trusted_domain or [])
    body_result = email_analyzer.analyze_body(body)
    merged = email_analyzer.merge_results(header_result, body_result)

    print(f"\n=== Email Analysis: {args.path} ===")
    print(f"Risk score: {merged.risk_score:.1f}/100  ->  {email_analyzer.classify(merged.risk_score)}")
    for f in merged.findings:
        print(f"  [{f.category}] {f.detail} (+{f.weight})")
    if not merged.findings:
        print("  No indicators found.")


def cmd_url(args: argparse.Namespace) -> None:
    print(f"\n=== Domain Reputation: {args.url} ===")
    verdict = domain_reputation.aggregate_verdict(args.url)
    print(json.dumps(verdict, indent=2, default=str))

    if args.sandbox:
        print(f"\n=== DOM Sandbox Inspection: {args.url} ===")
        report = dom_sandbox.inspect_url_sync(args.url, screenshot_path=args.screenshot or "")
        print(json.dumps(report.__dict__, indent=2, default=str))


def cmd_image(args: argparse.Namespace) -> None:
    print(f"\n=== Image Inspection: {args.path} ===")
    result = file_inspector.inspect_image(args.path)
    print(json.dumps(result.__dict__, indent=2, default=str))


def cmd_exe(args: argparse.Namespace) -> None:
    print(f"\n=== Static PE Analysis: {args.path} ===")
    result = exe_static_analysis.analyze_pe(args.path)
    print(json.dumps(result.__dict__, indent=2, default=str))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Phase 1 Threat Intelligence & Phishing Engine")
    sub = parser.add_subparsers(dest="command", required=True)

    p_email = sub.add_parser("email", help="Analyze a .eml file for BEC/phishing indicators")
    p_email.add_argument("path")
    p_email.add_argument("--trusted-domain", action="append",
                          help="Add a trusted domain (repeatable) for spoof/lookalike checks")
    p_email.set_defaults(func=cmd_email)

    p_url = sub.add_parser("url", help="Check a URL's reputation and optionally sandbox it")
    p_url.add_argument("url")
    p_url.add_argument("--sandbox", action="store_true", help="Also render the URL in the DOM sandbox")
    p_url.add_argument("--screenshot", help="Path to save a screenshot if sandboxing")
    p_url.set_defaults(func=cmd_url)

    p_image = sub.add_parser("image", help="Inspect EXIF + run steganography heuristics on an image")
    p_image.add_argument("path")
    p_image.set_defaults(func=cmd_image)

    p_exe = sub.add_parser("exe", help="Run static PE analysis on an executable")
    p_exe.add_argument("path")
    p_exe.set_defaults(func=cmd_exe)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    try:
        args.func(args)
    except FileNotFoundError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
