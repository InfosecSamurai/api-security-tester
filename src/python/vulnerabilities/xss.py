from __future__ import annotations

from typing import Any

from core.outcomes import finalize_check

from core.utils import build_url, get_request_options, make_api_request


def check(target_url: str, config: dict[str, Any]) -> dict[str, Any]:
    xss_config = config.get("xss", {})
    test_payloads = xss_config.get("test_payloads", [])
    parameter = xss_config.get("parameter", "input")
    endpoint = xss_config.get("test_endpoint", "")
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
        reflected = bool(payload) and payload in content
        content_type = next((value for key, value in response.get("headers", {}).items()
                             if key.lower() == "content-type"), "").split(";", 1)[0].strip().lower()
        html = content_type in {"text/html", "application/xhtml+xml"}
        status = "potential" if reflected and html else "no_finding"
        if response.get("status_code", 0) >= 300 or not content_type:
            status = "inconclusive"
        results.append({
            "payload": payload,
            "url": response.get("url"),
            "status_code": response.get("status_code"),
            "elapsed_ms": response.get("elapsed_ms"),
            "reflected": reflected,
            "content_type": content_type,
            "status": status,
            "vulnerable": False,
        })

    return finalize_check({
        "name": "Cross-Site Scripting (XSS)",
        "description": "Reports reflection in HTML as potential XSS; browser execution is not verified.",
        "severity": "Medium",
        "finding": any(result.get("vulnerable") for result in results),
        "results": results,
    })
