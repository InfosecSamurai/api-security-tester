# API Security Tester v1.1

A lightweight REST API scanner for authorized testing. **Python is the maintained implementation.** The experimental JavaScript implementation is not accepted for deployment; see [release acceptance](docs/RELEASE_ACCEPTANCE.md).

Use only on systems you own or are explicitly authorized to test. Validation in this release uses mocked responses and localhost exclusively. The existing payload lists, credential lists and request limits have not been expanded.

## Install and activate on Ubuntu or Kali WSL2

From the corrected repository root, create a virtual environment in that distribution:

```bash
python3 --version
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest src/python/tests -q
```

Create a fresh environment on Kali; never copy an Ubuntu virtual environment. Do not run `sudo pip`, use `--break-system-packages`, or overwrite an existing environment. If `.venv` already exists, activate the appropriate existing environment or choose a fresh path. Kali Python **3.14.7 must be validated on Kali**: this workspace has Python 3.12.3. Exact commands for staging and updating the original repository are in [Kali deployment](docs/KALI_DEPLOYMENT.md).

## Run the local acceptance lab

Terminal 1, from the repository root:

```bash
source .venv/bin/activate
python lab/mock_api.py
```

Terminal 2, from the same repository root:

```bash
source .venv/bin/activate
python src/python/main.py \
  --target http://127.0.0.1:8080 \
  --config lab/false_positive_test.yaml \
  --output reports
scan_exit=$?
printf 'Scanner exit code: %s\n' "$scan_exit"
```

Expected: **0 confirmed findings, 0 potential findings, 2 inconclusive checks, 0 execution errors; exit 2**. Generic HTTP 500 responses and a nonexistent rate-limit endpoint cannot establish a clean result. Stop the lab with Ctrl+C.

For another authorized API, replace the target and configure its endpoints explicitly. Do not treat default paths as proof that your application's protected resources have been tested.

## Results and exit codes

The existing `finding` and `vulnerable` booleans mean **confirmed** findings only. Each test row and each check also has a `status`:

| Status | Meaning |
| --- | --- |
| `confirmed` | Populated sensitive JSON field, structured login credential accepted, or successful access to an operator-designated protected endpoint without configured authentication. |
| `potential` | SQL error signature, raw reflection in HTML/XHTML, unstructured sensitive-data match, or a complete successful rate burst without HTTP 429; manual review required. |
| `inconclusive` | Missing/unsuitable endpoint, unexpected response, missing content type, incomplete burst, or no test cases; no vulnerability or clean result established. |
| `error` | Transport failure, blocked redirect/request, or detector execution failure. |
| `no_finding` | The configured check completed without evidence of a finding. This is not proof of security. |

A check may contain mixed outcomes. Its displayed status uses `error`, `confirmed`, `potential`, `inconclusive`, `no_finding` priority. Independent `finding`, `potential_finding`, `inconclusive`, and `error_count` fields retain mixed results. Summary findings/potential/inconclusive counts count **checks**, while errors count **individual failed requests plus detector exceptions**. `checks_run` includes attempted checks that raised exceptions.

| Exit | Meaning |
| --- | --- |
| `0` | At least one enabled check completed; no confirmed/potential findings, execution errors, or inconclusive checks. |
| `1` | Confirmed or potential findings, with no execution errors or inconclusive checks. |
| `2` | Configuration, execution or report-writing failure; any inconclusive check; or no enabled checks. Takes priority over exit 1. |

Reports are paired JSON and Markdown files under `reports/` by default. Their names contain microseconds and a UUID and are created exclusively to prevent overwrite. Both formats expose the same statuses, counters and test rows, including failures. Passwords and secret fields are redacted; sensitive response bodies and issued tokens are not stored.

## Configure

```bash
python src/python/main.py \
  --target http://127.0.0.1:8080 \
  --config src/python/config/config.yaml \
  --output reports
```

Custom YAML merges with [defaults](src/python/config/config.yaml). Disable checks you do not intend to run:

```yaml
general:
  timeout_seconds: 10
  verify_ssl: true
  allow_redirects: false
  user_agent: "api-security-tester/1.0"
  headers: {}

tests:
  sql_injection: true
  xss: true
  broken_auth: false
  sensitive_data: true
  rate_limiting: false

sql_injection:
  test_endpoint: "/search"
  parameter: "q"
xss:
  test_endpoint: "/search"
  parameter: "q"
sensitive_data:
  endpoints: ["/metadata"]
```

Endpoint paths remain relative to the base path for compatibility: target `http://127.0.0.1:8080/api` plus `/users` becomes `/api/users`. Absolute and protocol-relative endpoints must match the target's scheme, hostname and effective port. Origin boundaries permit other paths on the same origin; they are not a path-prefix authorization policy. URL credentials, base query strings, fragments, control characters, backslashes and ambiguous authorities are rejected. Enabled endpoints are preflighted before scanning.

Redirects default to **off**. If explicitly enabled, the scanner validates every destination before following, permits same-origin hops only, and follows at most five redirects. Changing HTTP to HTTPS or changing ports is a different origin. Redirect refusal is an execution error; a redirect left unfollowed is inconclusive.

The weak-login, protected-resource and sensitive-data probes omit **all configured headers**, including custom identity headers, and send only the configured User-Agent. They do not share cookies with prior checks. All requests ignore environment proxies and `.netrc` credentials to preserve direct target boundaries and unauthenticated semantics. This also disables environment CA-bundle overrides; use a system-trusted certificate. TLS verification stays enabled by default.

## Troubleshooting

- `No module named ...`: activate the correct environment, then run `python -m pip install -r requirements.txt`. Use `python -m pytest`, which selects that interpreter's pytest.
- `ensurepip`/venv unavailable: install your distribution's venv support for the selected Python, then create a fresh environment. Do not bypass system Python protections.
- Connection refused: start `python lab/mock_api.py`, verify the port, and rerun. Failures must appear in both reports and produce exit 2.
- Exit 2 with HTTP 404/500: correct the endpoint or investigate the server; an inconclusive result is expected.
- Request blocked: use endpoints and redirects on the exact authorized origin. Do not disable the boundary check.
- Permission error writing reports: choose an output directory writable by your user; report failures return exit 2.
- Lab port in use: stop your own prior lab process or change the lab port and target together. Do not terminate unrelated services.

## Experimental JavaScript

`src/javascript` retains its original implementation and known reporting/detector/scope limitations. It is **not repaired or release-accepted** by the Python v1.1 work. Node/Jest dependencies were unavailable here, so its existing tests were not run. When a working Linux Node/npm and project dependencies are already available, its test command is:

```bash
cd src/javascript
npm test -- --runInBand
```

Do not use the JavaScript scanner for deployment or external testing. See the [defect matrix and actual validation results](docs/RELEASE_ACCEPTANCE.md) for scope and remaining limitations.

## License

MIT
