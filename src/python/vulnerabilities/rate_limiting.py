from __future__ import annotations

import time
from typing import Any

from core.outcomes import finalize_check
from core.utils import build_url, get_request_options, make_api_request


def check(target_url: str, config: dict[str, Any]) -> dict[str, Any]:
    rate_config = config.get("rate_limiting", {})
    endpoint = rate_config.get("test_endpoint", "/api/data")
    max_requests = int(rate_config.get("max_requests", 20))
    threshold = float(rate_config.get("threshold_seconds", 10))
    delay = float(rate_config.get("delay_seconds", 0.05))
    if max_requests <= 0 or threshold <= 0 or delay < 0:
        raise ValueError("Rate limiting requires positive request/time bounds and nonnegative delay")
    url = build_url(target_url, endpoint)
    options = get_request_options(config)
    started = time.monotonic()
    attempts = []
    rate_limit_hit = False
    while time.monotonic() - started < threshold and len(attempts) < max_requests:
        response = make_api_request(url, method="GET", **options)
        code = response.get("status_code", 0)
        attempt = {"status_code": code, "vulnerable": False, "status": "no_finding"}
        if response.get("error"):
            attempt.update(error=response["error"], status="error")
        elif code == 429:
            rate_limit_hit = True
        elif not 200 <= code < 300:
            attempt["status"] = "inconclusive"
        attempts.append(attempt)
        # Do not continue bursting failing or nonexistent endpoints.
        if rate_limit_hit or attempt["status"] in {"error", "inconclusive"}:
            break
        if delay > 0 and len(attempts) < max_requests:
            time.sleep(delay)
    elapsed = max(time.monotonic() - started, 0.001)
    status = "no_finding" if rate_limit_hit else "inconclusive"
    if len(attempts) == max_requests and all(a["status"] == "no_finding" for a in attempts) and not rate_limit_hit:
        status = "potential"
    overview = {
        "endpoint": endpoint, "requests_sent": len(attempts), "time_elapsed": round(elapsed, 2),
        "rate_limit_hit": rate_limit_hit, "requests_per_second": round(len(attempts) / elapsed, 2),
        "last_status_code": attempts[-1]["status_code"] if attempts else None,
        "status_codes_seen": sorted({a["status_code"] for a in attempts if a["status_code"]}),
        "status": status, "vulnerable": False,
    }
    # Keep the original aggregate at results[0]; attach each failed request once
    # so shared accounting does not lose transport errors.
    return finalize_check({
        "name": "Rate Limiting", "severity": "Medium",
        "description": "A bounded successful burst without HTTP 429 is only a potential rate-limit weakness.",
        "results": [overview] + [a for a in attempts if a["status"] == "error"],
    })
