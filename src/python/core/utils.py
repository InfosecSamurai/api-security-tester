from __future__ import annotations

from copy import deepcopy
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

import requests


class RequestBlockedError(ValueError):
    """Raised before an out-of-origin or malformed request can be sent."""


def _origin(url: str) -> tuple[str, str, int]:
    if not isinstance(url, str) or any(ord(char) <= 32 or ord(char) == 127 for char in url) or "\\" in url:
        raise RequestBlockedError("URL contains whitespace, control characters or backslashes")
    try:
        parsed = urlparse(url)
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                or parsed.username is not None or parsed.password is not None or parsed.fragment):
            raise ValueError
        port = parsed.port
        host = parsed.hostname.encode("idna").decode("ascii").lower()
        return parsed.scheme, host, port if port is not None else (443 if parsed.scheme == "https" else 80)
    except (ValueError, UnicodeError) as exc:
        raise RequestBlockedError("Target must be an HTTP(S) URL without credentials or fragments") from exc


def normalize_base_url(url: str) -> str:
    _origin(url)
    if urlparse(url).query:
        raise RequestBlockedError("Target base URL must not contain a query string")
    return url.rstrip("/")


def build_url(base_url: str, endpoint: str = "") -> str:
    base = normalize_base_url(base_url)
    if not isinstance(endpoint, str):
        raise RequestBlockedError("Endpoint must be a string")
    if any(ord(char) <= 32 or ord(char) == 127 for char in endpoint) or "\\" in endpoint:
        raise RequestBlockedError("Endpoint contains unsafe characters")
    if endpoint.startswith("///"):
        raise RequestBlockedError("Endpoint has an ambiguous authority")
    parsed = urlparse(endpoint)
    if endpoint:
        relative = endpoint if parsed.scheme or endpoint.startswith("//") else endpoint.lstrip("/")
        url = urljoin(f"{base}/", relative)
    else:
        url = base
    if _origin(url) != _origin(base):
        raise RequestBlockedError("Endpoint is outside the authorized target origin")
    return url


def validate_endpoints(target: str, config: dict[str, Any]) -> None:
    """Preflight all enabled checks before issuing any requests."""
    enabled = config.get("tests", {})
    for name in ("sql_injection", "xss", "rate_limiting"):
        if enabled.get(name, True) is not False:
            build_url(target, config.get(name, {}).get("test_endpoint", ""))
    if enabled.get("broken_auth", True) is not False:
        for endpoint in config.get("broken_auth", {}).get("auth_endpoints", {}).values():
            if endpoint:
                build_url(target, endpoint)
    if enabled.get("sensitive_data", True) is not False:
        for endpoint in config.get("sensitive_data", {}).get("endpoints", []):
            build_url(target, endpoint)


def _sensitive_key(key: Any) -> bool:
    return any(marker in str(key).lower() for marker in
               ("password", "secret", "token", "key", "authorization", "cookie", "session"))


def redact_value(value: Any) -> Any:
    if isinstance(value, dict):
        redacted = {}
        for key, inner in value.items():
            if _sensitive_key(key):
                redacted[key] = "[REDACTED]"
            else:
                redacted[key] = redact_value(inner)
        return redacted
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, str) and "?" in value:
        parsed = urlparse(value)
        query = parse_qsl(parsed.query, keep_blank_values=True)
        if any(_sensitive_key(key) for key, _ in query):
            query = [(key, "[REDACTED]" if _sensitive_key(key) else inner) for key, inner in query]
            return urlunparse(parsed._replace(query=urlencode(query)))
    return value


def make_api_request(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    data: Any = None,
    json_data: Any = None,
    timeout: float = 10,
    verify_ssl: bool = True,
    allow_redirects: bool = False,
) -> dict[str, Any]:
    try:
        authorized_origin = _origin(url)
        # Disable environment proxies and .netrc authentication. Each call has
        # a fresh cookie jar; unauthenticated probes cannot inherit a login.
        with requests.Session() as session:
            session.trust_env = False
            for hop in range(6):
                response = session.request(
                    method=method.upper(), url=url, headers=headers or {},
                    params=params or {}, data=data, json=json_data, timeout=timeout,
                    verify=verify_ssl, allow_redirects=False,
                )
                if response.status_code in {301, 302, 303, 307, 308} and allow_redirects:
                    location = response.headers.get("Location")
                    if not location:
                        raise RequestBlockedError("Redirect has no destination")
                    if (location.startswith("///") or "\\" in location
                            or any(ord(char) <= 32 or ord(char) == 127 for char in location)):
                        raise RequestBlockedError("Redirect destination contains unsafe characters")
                    destination = urljoin(response.url, location)
                    if _origin(destination) != authorized_origin:
                        raise RequestBlockedError("Redirect is outside the authorized target origin")
                    if hop == 5:
                        raise RequestBlockedError("Redirect limit exceeded")
                    # Match Requests' browser-style redirect method handling.
                    if (response.status_code == 303 and method.upper() != "HEAD"
                            or response.status_code == 302 and method.upper() != "HEAD"
                            or response.status_code == 301 and method.upper() == "POST"):
                        method = "GET"
                        data = json_data = None
                        headers = {k: v for k, v in (headers or {}).items()
                                   if k.lower() not in {"content-type", "content-length", "transfer-encoding"}}
                    url, params = destination, None
                    continue
                return {
                    "status_code": response.status_code,
                    "headers": dict(response.headers),
                    "content": response.text,
                    "url": response.url,
                    "elapsed_ms": round(response.elapsed.total_seconds() * 1000, 2),
                }
    except RequestBlockedError as exc:
        return {"error": str(exc), "blocked": True}
    except requests.RequestException as exc:
        # Exception strings may contain credentials, query strings or bodies.
        return {"error": f"{type(exc).__name__}: request failed"}


def get_request_options(config: dict[str, Any], unauthenticated: bool = False) -> dict[str, Any]:
    general = deepcopy(config.get("general", {}))
    # Custom authentication header names are unknowable. Omit all configured
    # headers for unauthenticated probes, retaining only the scanner User-Agent.
    headers = {} if unauthenticated else (general.get("headers") or {})
    user_agent = general.get("user_agent")
    if user_agent:
        headers.setdefault("User-Agent", user_agent)
    return {
        "headers": headers,
        "timeout": float(general.get("timeout_seconds", 10)),
        "verify_ssl": bool(general.get("verify_ssl", True)),
        "allow_redirects": bool(general.get("allow_redirects", False)),
    }
