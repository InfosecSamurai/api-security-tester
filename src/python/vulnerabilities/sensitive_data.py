from __future__ import annotations

import json
import re
from typing import Any

from core.outcomes import finalize_check
from core.utils import build_url, get_request_options, make_api_request


def _has_value(value: Any) -> bool:
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, dict):
        return any(_has_value(item) for item in value.values())
    if isinstance(value, list):
        return any(_has_value(item) for item in value)
    return value is not None and not isinstance(value, bool) and value != 0


def _find_fields(value: Any, patterns: dict[str, re.Pattern], found: set[str]) -> None:
    if isinstance(value, dict):
        for key, inner in value.items():
            if _has_value(inner):
                found.update(name for name, pattern in patterns.items() if pattern.search(str(key)))
            _find_fields(inner, patterns, found)
    elif isinstance(value, list):
        for inner in value:
            _find_fields(inner, patterns, found)
    elif _has_value(value):
        # Identifier patterns describe values; secret patterns describe keys.
        found.update(name for name, pattern in patterns.items()
                     if name in {"ssn", "credit_card"} and pattern.search(str(value)))


def check(target_url: str, config: dict[str, Any]) -> dict[str, Any]:
    data_config = config.get("sensitive_data", {})
    patterns = {name: re.compile(pattern, re.IGNORECASE)
                for name, pattern in data_config.get("patterns", {}).items()}
    request_options = get_request_options(config, unauthenticated=True)
    results = []
    for endpoint in data_config.get("endpoints", []):
        response = make_api_request(build_url(target_url, endpoint), method="GET", **request_options)
        if "error" in response:
            results.append({"endpoint": endpoint, "error": response["error"], "vulnerable": False})
            continue
        content = response.get("content", "") or ""
        found: set[str] = set()
        structured = True
        try:
            _find_fields(json.loads(content), patterns, found)
        except (ValueError, TypeError):
            structured = False
            found.update(name for name, pattern in patterns.items() if pattern.search(content))
        status_code = response.get("status_code", 0)
        status = "no_finding"
        if not 200 <= status_code < 300:
            status = "no_finding" if status_code in {401, 403} else "inconclusive"
        elif found:
            status = "confirmed" if structured else "potential"
        elif not structured:
            status = "inconclusive"
        results.append({
            "endpoint": endpoint, "status_code": status_code,
            "elapsed_ms": response.get("elapsed_ms"), "status": status,
            "sensitive_data_exposed": status == "confirmed",
            "fields_found": sorted(found), "vulnerable": status == "confirmed",
        })
    return finalize_check({
        "name": "Sensitive Data Exposure",
        "description": "Checks unauthenticated JSON for populated sensitive fields; text matches need review.",
        "severity": "High", "results": results,
    })
