"""Detector, boundary, accounting and reporting regressions for BUG-001..014."""
from copy import deepcopy
from datetime import datetime
import json
from pathlib import Path
from unittest.mock import Mock

import pytest
import requests

from core.config_loader import DEFAULT_CONFIG
from core.reporter import generate_report
from core.scanner import APIScanner
from core.utils import (RequestBlockedError, build_url, get_request_options,
                        make_api_request, normalize_base_url)
from vulnerabilities import broken_auth, rate_limiting, sensitive_data, sql_injection, xss
import main

TARGET = "http://127.0.0.1:8080/api"
MODULES = [sql_injection, xss, broken_auth, sensitive_data, rate_limiting]


@pytest.fixture
def config():
    cfg = deepcopy(DEFAULT_CONFIG)
    cfg["rate_limiting"].update(max_requests=3, delay_seconds=0)
    return cfg


def response(code=200, body="{}", content_type="application/json"):
    return {"status_code": code, "content": body, "headers": {"Content-Type": content_type},
            "url": TARGET, "elapsed_ms": 1}


def mock_response(monkeypatch, module, value):
    mock = Mock(return_value=value)
    monkeypatch.setattr(module, "make_api_request", mock)
    return mock


@pytest.mark.parametrize("code", [200, 400, 500, 503])
def test_bug001_generic_response_is_not_sqli(monkeypatch, config, code):
    mock_response(monkeypatch, sql_injection, response(code, '{"error":"Internal error"}'))
    result = sql_injection.check(TARGET, config)
    assert result["finding"] is False
    assert result["status"] == ("inconclusive" if code >= 300 else "no_finding")


def test_sql_signature_is_potential_not_confirmed(monkeypatch, config):
    mock_response(monkeypatch, sql_injection, response(500, "MySQL SQL syntax error"))
    result = sql_injection.check(TARGET, config)
    assert result["status"] == "potential"
    assert result["results"][0]["matched_signatures"]
    assert not result["finding"]


@pytest.mark.parametrize("value", [None, "", "   ", [], {}, False, 0, [None, ""], {"value": None}])
def test_bug002_empty_sensitive_values(monkeypatch, config, value):
    body = {"users": [{"password": value, "api_key": value, "secret": value, "access_token": value}]}
    mock_response(monkeypatch, sensitive_data, response(body=json.dumps(body)))
    result = sensitive_data.check(TARGET, config)
    assert result["status"] == "no_finding"
    assert all(not row["fields_found"] for row in result["results"])


@pytest.mark.parametrize("body,expected", [
    ({"users": [{"password": "canary-password"}]}, "password"),
    ({"api_key": "canary-key"}, "api_key"),
    ({"profile": {"id": "123-45-6789"}}, "ssn"),
])
def test_populated_sensitive_fields_are_detected_without_values(monkeypatch, config, body, expected):
    mock_response(monkeypatch, sensitive_data, response(body=json.dumps(body)))
    result = sensitive_data.check(TARGET, config)
    assert result["status"] == "confirmed"
    assert expected in result["results"][0]["fields_found"]
    assert "canary" not in json.dumps(result)


@pytest.mark.parametrize("code", [401, 403, 404, 500])
def test_sensitive_error_responses_do_not_confirm_exposure(monkeypatch, config, code):
    mock_response(monkeypatch, sensitive_data, response(code, '{"password":"denied"}'))
    assert not sensitive_data.check(TARGET, config)["finding"]


def test_unstructured_secret_keyword_is_only_potential(monkeypatch, config):
    mock_response(monkeypatch, sensitive_data, response(body="password required", content_type="text/plain"))
    result = sensitive_data.check(TARGET, config)
    assert result["status"] == "potential"
    assert not result["finding"]


@pytest.mark.parametrize("code", [301, 400, 401, 403, 404, 500, 503])
def test_bug003_unsuccessful_rate_burst_is_inconclusive(monkeypatch, config, code):
    request = mock_response(monkeypatch, rate_limiting, response(code))
    result = rate_limiting.check(TARGET, config)
    assert result["status"] == "inconclusive"
    assert not result["finding"]
    assert request.call_count == 1


@pytest.mark.parametrize("code,status", [(200, "potential"), (429, "no_finding")])
def test_rate_observation_never_confirms_missing_limit(monkeypatch, config, code, status):
    request = mock_response(monkeypatch, rate_limiting, response(code))
    result = rate_limiting.check(TARGET, config)
    assert result["status"] == status
    assert not result["finding"]
    assert request.call_count == (3 if code == 200 else 1)


@pytest.mark.parametrize("module", MODULES)
def test_bug004_each_request_error_is_counted(monkeypatch, config, module):
    config["tests"] = {m.__name__.split(".")[-1]: m is module for m in MODULES}
    request = mock_response(monkeypatch, module, {"error": "ConnectionError: request failed"})
    result = APIScanner(TARGET, config).run_scan()
    assert result["status"] == "error"
    assert result["summary"]["errors"] == request.call_count > 0
    assert result["summary"]["checks_run"] == 1
    assert result["summary"]["findings"] == 0
    assert result["vulnerabilities"][0]["status"] == "error"


def test_bug004_mixed_success_and_failure_remain_visible(monkeypatch, config):
    config["tests"] = {m.__name__.split(".")[-1]: m is sensitive_data for m in MODULES}
    monkeypatch.setattr(sensitive_data, "make_api_request", Mock(side_effect=[
        response(body='{"password":"canary-secret"}'), {"error": "Timeout"}, response(401)]))
    result = APIScanner(TARGET, config).run_scan()
    check = result["vulnerabilities"][0]
    assert check["status"] == "error" and check["finding"]
    assert result["summary"]["errors"] == 1
    assert result["summary"]["findings"] == 1


def test_bug005_failed_module_is_not_no_finding(monkeypatch, config, tmp_path):
    scanner = APIScanner(TARGET, config)
    scanner.vulnerability_checks = [("failed", Mock(side_effect=ValueError("canary-secret")))]
    scan = scanner.run_scan()
    paths = generate_report(scan, str(tmp_path))
    report = json.loads(Path(paths["json"]).read_text())
    markdown = Path(paths["markdown"]).read_text()
    assert report["vulnerabilities"][0]["status"] == "error"
    assert "**Status:** error" in markdown
    assert "ValueError: check failed" in markdown
    assert "No Finding" not in markdown and "canary-secret" not in markdown
    assert scan["summary"]["checks_run"] == scan["summary"]["errors"] == 1


@pytest.mark.parametrize("endpoint", [
    "http://127.0.0.2:8080/escape", "//127.0.0.2:8080/escape",
    "https://127.0.0.1:8080/escape", "http://127.0.0.1:8081/escape",
    "http://user:pass@127.0.0.1:8080/", "http://127.0.0.1:bad/", "ftp://127.0.0.1/file",
    "\\\\127.0.0.2\\escape", "/path\nheader", "///127.0.0.2:8080/escape",
])
def test_bug007_out_of_origin_and_ambiguous_endpoints_rejected(endpoint):
    with pytest.raises(RequestBlockedError):
        build_url(TARGET, endpoint)


@pytest.mark.parametrize("base", ["http://user:pass@127.0.0.1/", "http://127.0.0.1:bad/",
                                  "http://127.0.0.1/?token=secret", "http://127.0.0.1/#fragment"])
def test_unsafe_targets_rejected(base):
    with pytest.raises(RequestBlockedError):
        normalize_base_url(base)


def test_same_origin_default_ports_and_existing_base_path_semantics():
    assert build_url("http://LOCALHOST/api", "http://localhost:80/users") == "http://localhost:80/users"
    assert build_url(TARGET, "/users") == TARGET + "/users"


@pytest.mark.parametrize("section", ["sql_injection", "xss", "broken_auth", "sensitive_data", "rate_limiting"])
def test_bug007_every_enabled_endpoint_preflighted(monkeypatch, config, section):
    invalid = "http://127.0.0.2/forbidden"
    if section == "broken_auth":
        config[section]["auth_endpoints"]["protected"] = invalid
    elif section == "sensitive_data":
        config[section]["endpoints"] = ["/safe", invalid]
    else:
        config[section]["test_endpoint"] = invalid
    transport = Mock(side_effect=AssertionError("Must not send requests"))
    monkeypatch.setattr(requests.Session, "request", transport)
    with pytest.raises(RequestBlockedError):
        APIScanner(TARGET, config)
    transport.assert_not_called()


def fake_http(code, location=None):
    res = requests.Response()
    res.status_code = code
    res.url = TARGET
    res._content = b'{}'
    if location is not None:
        res.headers["Location"] = location
    return res


@pytest.mark.parametrize("location", ["http://127.0.0.2:8080/", "//127.0.0.2/",
                                      "https://127.0.0.1:8080/", "http://127.0.0.1:8081/",
                                      "http://user:pass@127.0.0.1:8080/", "http://127.0.0.1:bad/"])
def test_bug008_redirect_destination_blocked_before_second_request(monkeypatch, location):
    transport = Mock(return_value=fake_http(302, location))
    monkeypatch.setattr(requests.Session, "request", transport)
    result = make_api_request(TARGET, allow_redirects=True, headers={"Authorization": "canary"})
    assert result["blocked"] and result["error"]
    assert transport.call_count == 1
    assert transport.call_args.kwargs["allow_redirects"] is False


def test_redirect_defaults_off(monkeypatch):
    transport = Mock(return_value=fake_http(302, "http://127.0.0.2/"))
    monkeypatch.setattr(requests.Session, "request", transport)
    assert make_api_request(TARGET)["status_code"] == 302
    assert get_request_options({})["allow_redirects"] is False
    assert transport.call_count == 1


def test_same_origin_redirect_followed_and_loops_bounded(monkeypatch):
    transport = Mock(side_effect=[fake_http(302, "/next"), fake_http(200)])
    monkeypatch.setattr(requests.Session, "request", transport)
    assert make_api_request(TARGET, allow_redirects=True)["status_code"] == 200
    assert transport.call_args.kwargs["url"] == "http://127.0.0.1:8080/next"
    transport = Mock(return_value=fake_http(302, "/loop"))
    monkeypatch.setattr(requests.Session, "request", transport)
    assert make_api_request(TARGET, allow_redirects=True)["blocked"]
    assert transport.call_count == 6


def test_transport_failure_messages_do_not_expose_credentials(monkeypatch):
    monkeypatch.setattr(requests.Session, "request", Mock(side_effect=requests.ConnectionError("canary-password")))
    assert make_api_request(TARGET) == {"error": "ConnectionError: request failed"}


def test_bug010_same_instant_reports_are_unique(monkeypatch, tmp_path):
    frozen = Mock()
    frozen.now.return_value = datetime(2026, 1, 1)
    monkeypatch.setattr("core.reporter.datetime", frozen)
    scan = {"summary": {}, "vulnerabilities": []}
    paths = [generate_report(scan, str(tmp_path)) for _ in range(10)]
    assert len({pair["json"] for pair in paths}) == 10
    assert len(list(tmp_path.iterdir())) == 20
    for pair in paths:
        assert Path(pair["json"]).stem == Path(pair["markdown"]).stem


@pytest.mark.parametrize("body", [
    '{"error":"invalid token or session"}', '{"message":"token required"}',
    '{"token":null}', '{"access_token":""}', '{"token":false}', '{"token":123}',
    '{"error":"invalid credentials", "token":"misleading"}',
    '{"success":false, "session":"misleading"}',
    '{"status":"failed", "token":"misleading"}',
    'Your token or session is invalid',
])
def test_bug011_error_keywords_never_prove_authentication(monkeypatch, config, body):
    config["broken_auth"]["auth_endpoints"]["protected"] = None
    mock_response(monkeypatch, broken_auth, response(body=body))
    assert not broken_auth.check(TARGET, config)["finding"]


def test_structured_login_credential_detected_and_redacted(monkeypatch, config, tmp_path):
    config["broken_auth"]["auth_endpoints"]["protected"] = None
    mock_response(monkeypatch, broken_auth, response(body='{"access_token":"canary-issued-token"}'))
    result = broken_auth.check(TARGET, config)
    assert result["status"] == "confirmed"
    paths = generate_report({"vulnerabilities": [result]}, str(tmp_path))
    for path in paths.values():
        text = Path(path).read_text()
        assert '"password": "admin"' not in text
        assert "canary-issued-token" not in text
        assert "[REDACTED]" in text


@pytest.mark.parametrize("module", [broken_auth, sensitive_data])
def test_bug012_unauthenticated_requests_omit_all_configured_headers(monkeypatch, config, module):
    headers = {"authorization": "Bearer canary", "COOKIE": "session=canary",
               "X-API-Key": "canary", "Custom-Identity": "canary"}
    config["general"]["headers"] = headers.copy()
    request = mock_response(monkeypatch, module, response(401))
    module.check(TARGET, config)
    for call in request.call_args_list:
        assert call.kwargs["headers"] == {"User-Agent": config["general"]["user_agent"]}
    assert config["general"]["headers"] == headers


def test_environment_auth_and_proxies_disabled(monkeypatch):
    seen = []
    def transport(session, **kwargs):
        seen.append(session.trust_env)
        assert not session.cookies
        return fake_http(200)
    monkeypatch.setattr(requests.Session, "request", transport)
    make_api_request(TARGET)
    assert seen == [False]


@pytest.mark.parametrize("content_type,status", [
    ("application/json", "no_finding"), ("text/plain", "no_finding"),
    ("text/html; charset=UTF-8", "potential"), ("application/xhtml+xml", "potential"),
    ("", "inconclusive"),
])
def test_bug013_bug014_reflection_needs_html_and_never_confirms(monkeypatch, config, content_type, status):
    payload = config["xss"]["test_payloads"][0]
    mock_response(monkeypatch, xss, response(body=payload, content_type=content_type))
    result = xss.check(TARGET, config)
    assert result["status"] == status
    assert not result["finding"]
    assert result["results"][0]["reflected"]


def test_xss_escaped_html_is_not_reflected(monkeypatch, config):
    mock_response(monkeypatch, xss, response(body="&lt;script&gt;", content_type="text/html"))
    assert xss.check(TARGET, config)["status"] == "no_finding"


@pytest.mark.parametrize("status", ["confirmed", "potential", "inconclusive", "error", "no_finding"])
def test_json_markdown_consistency_for_every_status(tmp_path, status):
    config = deepcopy(DEFAULT_CONFIG)
    scanner = APIScanner(TARGET, config)
    row = {"status": status, "vulnerable": status == "confirmed"}
    if status == "error":
        row["error"] = "Timeout"
    scanner.vulnerability_checks = [("example", lambda *args: {"name": "Example", "results": [row]})]
    scan = scanner.run_scan()
    paths = generate_report(scan, str(tmp_path))
    data = json.loads(Path(paths["json"]).read_text())
    text = Path(paths["markdown"]).read_text()
    assert data == scan
    check = data["vulnerabilities"][0]
    assert f"**Status:** {check['status']}" in text
    assert f"**Confirmed Finding:** {check['finding']}" in text
    assert json.dumps(check["results"], indent=2) in text
    for field, label in [("checks_run", "Checks Run"), ("findings", "Findings"),
                         ("potential_findings", "Potential Findings"),
                         ("inconclusive", "Inconclusive Checks"), ("errors", "Errors")]:
        assert f"**{label}:** {data['summary'][field]}" in text


@pytest.mark.parametrize("row,expected", [
    ({"status": "no_finding"}, 0), ({"status": "confirmed"}, 1),
    ({"status": "potential"}, 1), ({"status": "inconclusive"}, 2),
    ({"status": "error", "error": "ConnectionError"}, 2),
])
def test_bug006_cli_exit_codes(monkeypatch, config, tmp_path, row, expected):
    scanner = APIScanner(TARGET, config)
    scanner.vulnerability_checks = [("example", lambda *args: {"results": [row]})]
    monkeypatch.setattr(main, "APIScanner", lambda **kwargs: scanner)
    monkeypatch.setattr("sys.argv", ["main", "--target", TARGET, "--output", str(tmp_path)])
    assert main.main() == expected


def test_report_write_failure_exit_code(monkeypatch, config, tmp_path):
    monkeypatch.setattr(main, "generate_report", Mock(side_effect=PermissionError("denied")))
    monkeypatch.setattr(main.APIScanner, "run_scan", Mock(return_value={}))
    monkeypatch.setattr("sys.argv", ["main", "--target", TARGET, "--output", str(tmp_path)])
    assert main.main() == 2


def test_no_enabled_checks_is_inconclusive(config):
    config["tests"] = dict.fromkeys(config["tests"], False)
    result = APIScanner(TARGET, config).run_scan()
    assert result["status"] == "inconclusive"
    assert result["summary"]["checks_run"] == 0


@pytest.mark.parametrize("body", [
    '{"error":"invalid token or session"}',
    '{"message":"session expired"}',
    '{"authenticated":false}',
])
def test_bug011_protected_200_authentication_error_is_not_access(monkeypatch, config, body):
    config["broken_auth"]["test_credentials"] = []
    mock_response(monkeypatch, broken_auth, response(body=body))
    result = broken_auth.check(TARGET, config)
    assert result["status"] == "no_finding"
    assert not result["results"][0]["accessible_without_auth"]


def test_bug011_error_message_with_nonempty_token_is_rejected(monkeypatch, config):
    config["broken_auth"]["auth_endpoints"]["protected"] = None
    mock_response(monkeypatch, broken_auth, response(body='{"message":"invalid session", "token":"canary"}'))
    assert not broken_auth.check(TARGET, config)["finding"]


def test_query_credentials_redacted_in_both_reports(tmp_path):
    result = {"vulnerabilities": [{"results": [{"url": TARGET + "?api_key=canary-key&input=test"}]}]}
    paths = generate_report(result, str(tmp_path))
    for path in paths.values():
        text = Path(path).read_text()
        assert "canary-key" not in text
        assert "input=test" in text


@pytest.mark.parametrize("location", ["///127.0.0.2/path", " /path", "/path\n", "\\\\127.0.0.2\\path"])
def test_ambiguous_redirect_location_is_rejected(monkeypatch, location):
    transport = Mock(return_value=fake_http(302, location))
    monkeypatch.setattr(requests.Session, "request", transport)
    assert make_api_request(TARGET, allow_redirects=True)["blocked"]
    assert transport.call_count == 1


@pytest.mark.parametrize("status_code,method,expected", [(302, "POST", "GET"), (303, "POST", "GET"),
                                                       (307, "POST", "POST"), (308, "POST", "POST")])
def test_safe_redirect_method_handling(monkeypatch, status_code, method, expected):
    transport = Mock(side_effect=[fake_http(status_code, "/next"), fake_http(200)])
    monkeypatch.setattr(requests.Session, "request", transport)
    assert make_api_request(TARGET, method=method, json_data={"example": "body"},
                            params={"q": "example"}, allow_redirects=True)["status_code"] == 200
    call = transport.call_args.kwargs
    assert call["method"] == expected
    assert call["params"] == {}
    assert call["json"] == ({"example": "body"} if expected == "POST" else None)
