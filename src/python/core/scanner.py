from __future__ import annotations

import time
from typing import Any, Callable

from core.outcomes import finalize_check
from core.utils import normalize_base_url, validate_endpoints

from vulnerabilities import broken_auth, rate_limiting, sensitive_data, sql_injection, xss


class APIScanner:
    def __init__(self, target_url: str, config: dict[str, Any]):
        self.target_url = normalize_base_url(target_url)
        validate_endpoints(self.target_url, config)
        self.config = config
        self.vulnerability_checks: list[tuple[str, Callable[[str, dict[str, Any]], dict[str, Any]]]] = [
            ("sql_injection", sql_injection.check),
            ("xss", xss.check),
            ("broken_auth", broken_auth.check),
            ("sensitive_data", sensitive_data.check),
            ("rate_limiting", rate_limiting.check),
        ]

    def run_scan(self) -> dict[str, Any]:
        started = time.time()
        results: dict[str, Any] = {
            "target": self.target_url,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "vulnerabilities": [],
            "summary": {
                "checks_run": 0,
                "findings": 0,
                "errors": 0,
                "potential_findings": 0,
                "inconclusive": 0,
            },
        }

        enabled_tests = self.config.get("tests", {})
        for check_name, check in self.vulnerability_checks:
            if enabled_tests.get(check_name, True) is False:
                continue

            results["summary"]["checks_run"] += 1
            try:
                result = finalize_check(check(self.target_url, self.config))
            except Exception as exc:  # preserve attempted checks and continue
                result = finalize_check({
                    "name": check_name, "severity": "Unknown", "finding": False,
                    "error": f"{type(exc).__name__}: check failed", "results": [],
                })
            results["vulnerabilities"].append(result)
            results["summary"]["findings"] += int(result["finding"])
            results["summary"]["potential_findings"] += int(result["potential_finding"])
            results["summary"]["inconclusive"] += int(result["inconclusive"])
            results["summary"]["errors"] += result["error_count"]

        summary = results["summary"]
        results["status"] = ("error" if summary["errors"] else
                             "inconclusive" if summary["inconclusive"] or not summary["checks_run"] else
                             "findings" if summary["findings"] or summary["potential_findings"] else "completed")
        results["summary"]["duration_seconds"] = round(time.time() - started, 2)
        return results
