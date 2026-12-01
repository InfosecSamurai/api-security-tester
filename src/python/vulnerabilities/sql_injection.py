from __future__ import annotations

from typing import Any

from core.outcomes import finalize_check

from core.utils import build_url, get_request_options, make_api_request


def check(target_url: str, config: dict[str, Any]) -> dict[str, Any]:
    sql_config = config.get("sql_injection", {})
    test_payloads = sql_config.get("test_payloads", [])
    parameter = sql_config.get("parameter", "input")
    endpoint = sql_config.get("test_endpoint", "")
    error_signatures = [signature.lower() for signature in sql_config.get("error_signatures", [])]
    request_options = get_request_options(config)

    results = []
    for payload in test_payloads:
        response = make_api_request(
            build_url(target_url, endpoint),
            method="GET",
            params={parameter: payload},
            **request_options,
        )

        if "error" in response:
            results.append({"payload": payload, "error": response["error"], "vulnerable": False})
            continue

        content = response.get("content", "") or ""
        content_lower = content.lower()
        matched_signatures = [signature for signature in error_signatures if signature in content_lower]
        status_code = response.get("status_code", 0)
        status = "potential" if matched_signatures else ("inconclusive" if status_code >= 300 else "no_finding")
        results.append({
            "payload": payload,
            "url": response.get("url"),
            "status_code": response.get("status_code"),
            "elapsed_ms": response.get("elapsed_ms"),
            "matched_signatures": matched_signatures,
            "status": status,
            "vulnerable": False,
        })

    return finalize_check({
        "name": "SQL Injection",
        "description": "Looks for SQL error signatures; these alone do not confirm SQL injection.",
        "severity": "High",
        "finding": any(result.get("vulnerable") for result in results),
        "results": results,
    })
