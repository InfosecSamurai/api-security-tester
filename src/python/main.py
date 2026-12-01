#!/usr/bin/env python3
from __future__ import annotations

import argparse
import sys

from core.config_loader import load_config
from core.scanner import APIScanner
from core.utils import normalize_base_url
from core.reporter import generate_report


def main() -> int:
    parser = argparse.ArgumentParser(description="API Security Tester")
    parser.add_argument("--target", required=True, help="Target API base URL, for example https://example.com/api")
    parser.add_argument("--config", default=None, help="Optional YAML configuration file path")
    parser.add_argument("--output", default="reports", help="Output directory for reports")
    args = parser.parse_args()

    try:
        target = normalize_base_url(args.target)
        config = load_config(args.config)
        scanner = APIScanner(target_url=target, config=config)
    except Exception as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    print(f"Starting security scan for {target}")
    scan_results = scanner.run_scan()

    print("Generating reports...")
    try:
        report_paths = generate_report(scan_results, output_dir=args.output)
    except Exception as exc:
        print(f"Report error: {type(exc).__name__}: unable to write reports", file=sys.stderr)
        return 2
    print(f"JSON report: {report_paths['json']}")
    print(f"Markdown report: {report_paths['markdown']}")
    print(
        "Summary: "
        f"{scan_results['summary']['checks_run']} checks, "
        f"{scan_results['summary']['findings']} confirmed findings, "
        f"{scan_results['summary']['potential_findings']} potential findings, "
        f"{scan_results['summary']['inconclusive']} inconclusive checks, "
        f"{scan_results['summary']['errors']} errors"
    )
    summary = scan_results["summary"]
    if summary["errors"] or summary["inconclusive"] or not summary["checks_run"]:
        return 2
    return 1 if summary["findings"] or summary["potential_findings"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
