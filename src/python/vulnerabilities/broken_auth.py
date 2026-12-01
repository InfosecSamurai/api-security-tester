from __future__ import annotations

import json
import re
from typing import Any

from core.outcomes import finalize_check
from core.utils import build_url, get_request_options, make_api_request, redact_value


def _has_authentication_error(value: Any) -> bool:
    if isinstance(value, dict):
        for key, inner in value.items():
            key = str(key).lower()
            if key in {"error", "errors"} and inner:
                return True
            if key in {"success", "authenticated"} and inner is False:
                return True
            if key in {"status", "message", "detail", "reason"} and isinstance(inner, str):
                if re.search(r"\b(error|invalid|expired|failed|failure|unauthorized|denied|required|missing)\b", inner, re.I):
                    return True
            if _has_authentication_error(inner):
                return True
    elif isinstance(value, list):
        return any(_has_authentication_error(inner) for inner in value)
    return False


def _error_response(content: str) -> bool:
    try:
        return _has_authentication_error(json.loads(content))
    except (ValueError, TypeError):
        return False


def _content_contains_success_indicator(content: str, indicators: list[str]) -> bool:
    """Require a structured nonempty credential, never a keyword in prose."""
    try:
        body = json.loads(content)
    except (ValueError, TypeError):
        return False
    if not isinstance(body, dict):
        return False

    def credential(value: Any) -> bool:
        if not isinstance(value, dict):
            return False
        for key, inner in value.items():
            if str(key).lower() in {indicator.lower() for indicator in indicators}:
                if isinstance(inner, str) and inner.strip():
                    return True
            if credential(inner):
                return True
        return False

    return not _has_authentication_error(body) and credential(body)


def check(target_url: str, config: dict[str, Any]) -> dict[str, Any]:
    auth_config = config.get("broken_auth", {})
    endpoints = auth_config.get("auth_endpoints", {"login": "/login", "protected": "/admin"})
    indicators = auth_config.get("success_indicators", ["token", "session"])
    # Both credential checks and protected probes must be independent of any
    # configured identity or previous login response.
    options = get_request_options(config, unauthenticated=True)
    results = []
    for creds in auth_config.get("test_credentials", []):
        response = make_api_request(build_url(target_url, endpoints.get("login", "/login")),
                                    method="POST", json_data=creds, **options)
        if "error" in response:
            results.append({"test": "weak_credentials", "credentials": redact_value(creds),
                            "error": response["error"], "vulnerable": False})
            continue
        status_code = response.get("status_code", 0)
        accepted = status_code in {200, 201} and _content_contains_success_indicator(response.get("content", ""), indicators)
        rejected = _error_response(response.get("content", ""))
        status = "confirmed" if accepted else ("no_finding" if status_code in {400, 401, 403} or rejected else "inconclusive")
        results.append({"test": "weak_credentials", "credentials": redact_value(creds),
                        "status_code": status_code, "elapsed_ms": response.get("elapsed_ms"),
                        "status": status, "vulnerable": accepted})
    endpoint = endpoints.get("protected")
    if endpoint:
        response = make_api_request(build_url(target_url, endpoint), method="GET", **options)
        status_code = response.get("status_code", 0)
        rejected = _error_response(response.get("content", ""))
        accessible = status_code in {200, 201, 202} and not rejected
        results.append({
            "test": "unauthenticated_protected_endpoint_access", "endpoint": endpoint,
            "status_code": status_code, "accessible_without_auth": accessible,
            "status": "confirmed" if accessible else ("no_finding" if status_code in {401, 403} or rejected else "inconclusive"),
            "vulnerable": accessible, "error": response.get("error"),
        })
    return finalize_check({
        "name": "Broken Authentication", "severity": "High",
        "description": "Tests configured weak credentials and unauthenticated access to an operator-designated protected endpoint.",
        "results": results,
    })
