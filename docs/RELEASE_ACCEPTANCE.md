# v1.1 repair and release acceptance

Date: 2026-11-30. Source branch: `development/v1.1`. Baseline: `95c6c0c`.

**Python repair acceptance passed in the Ubuntu development workspace. Kali deployment acceptance remains pending.** No original Kali files, environments or backups were modified. No remote push or external-target security request was made.

## Actual validation results

| Validation | Actual result |
| --- | --- |
| Clean baseline | `development/v1.1` at `95c6c0c`, no initial tracked or untracked changes. |
| Original Python tests before repair | **7 passed in 1.60s**, all transport calls mocked. |
| Final Python suite | **128 passed in 8.21s**, including the original 7 and 121 added cases. No failures or skips. |
| Existing false-positive lab, real HTTP and CLI | 3 checks; **0 confirmed, 0 potential, 2 inconclusive, 0 errors; exit 2**. |
| Connection refusal, real CLI | 3 checks; **0 confirmed, 6 request errors; exit 2**. Four SQL attempts, one sensitive-data request, one aborted rate probe. All check statuses are `error`. |
| Clean response / authentication denial, real CLI | **Exit 0**, scan status `completed`. |
| Populated sensitive JSON field, real CLI | **Exit 1**, one confirmed finding; secret value omitted from reports. |
| Potential finding CLI | **Exit 1** with a mocked potential outcome and no incomplete/error outcomes. |
| Out-of-origin configured endpoint, real CLI | **Exit 2 before any HTTP request**; no scan reports produced. |
| Redirect enforcement, real HTTP | Same-origin redirect followed; cross-origin redirect and second-hop escape blocked; second loopback server received **zero requests**. |
| JSON / Markdown consistency | All five statuses, counters, test rows and module errors checked. Mixed confirmed/error results retain both flags and counts. |
| Report collisions | Ten report pairs at the same frozen timestamp produce twenty distinct files. Files are created exclusively. |
| Credential protection | Passwords, query credentials and issued tokens absent from generated evidence; errors sanitized; configured identity headers omitted from unauthenticated requests. |
| JavaScript tests | **Not run**: Linux Node and project `node_modules` absent. Windows npm failed WSL detection; Windows Node failed WSL socket interoperability. |

The final suite ran using Python **3.12.3**, requests **2.31.0**, PyYAML **6.0.1**, and pytest **9.2.0**. No Python packages were installed globally or downloaded. A local `.venv` supplied the interpreter; pytest and its dependencies were read from an existing local Python 3.12 environment and requests/PyYAML from Ubuntu's system package directory. The exact development validation invocation was:

```bash
PYTHONPATH=/home/infosecsamurai/.venvs/treeforge-m1/lib/python3.12/site-packages:/usr/lib/python3/dist-packages \
  .venv/bin/python -m pytest src/python/tests -q \
  --basetemp=release-artifacts/pytest \
  --junitxml=release-artifacts/python-tests.xml
```

The sandbox initially denied socket creation. The successful final run used approved execution outside that sandbox so loopback servers could bind. Tests guard DNS and socket connections against non-local destinations; CLI subprocess tests use explicit loopback URLs and same-origin redirects only. The original scanner smoke test now also mocks its remaining transport calls; its original assertions remain intact.

Reproducible installation in a fresh environment uses `python -m pip install -r requirements.txt`, then `python -m pytest src/python/tests -q`. A fresh package installation and Python 3.14.7 were **not** tested here. See [Kali commands](KALI_DEPLOYMENT.md).

Generated local evidence, intentionally excluded from Git:

- `release-artifacts/python-tests.xml`: all 128 test-case results.
- `release-artifacts/pytest/`: original generated report fixtures from the final test run.
- `release-artifacts/false-positive-lab.json` and `.md`: copied acceptance-lab reports.
- `release-artifacts/connection-refusal.json` and `.md`: copied failed-scan reports.
- `release-artifacts/api-security-tester-v1.1.bundle`: local commit transfer bundle.

## Defect resolution matrix

All resolutions below apply to the maintained **Python** implementation.

| Defect | Resolution | Regression evidence |
| --- | --- | --- |
| BUG-001 | Generic 500/503 responses are inconclusive. SQL error signatures are potential evidence, never confirmation of injection. | `test_bug001_generic_response_is_not_sqli`, `test_sql_signature_is_potential_not_confirmed`, actual false-positive lab. |
| BUG-002 | Inspect JSON fields recursively and require populated values; null, whitespace, empty containers, false and zero do not establish exposure. Text-only matches remain potential. | `test_bug002_empty_sensitive_values`, populated/nested field positive controls, unauthorized-response controls. |
| BUG-003 | Rate burst stops on unsuccessful responses; 404/auth/server errors are inconclusive. Only successful bounded bursts can raise a potential finding. | `test_bug003_unsuccessful_rate_burst_is_inconclusive`, 200/429 controls, actual lab. |
| BUG-004 | Shared row normalization counts every transport failure; module exceptions count as execution errors. Rate limiting retains failed-request evidence. | `test_bug004_each_request_error_is_counted` for all five modules, mixed-success/error test, real refusal scan with six errors. |
| BUG-005 | Failed checks have explicit error status and visible error details in both formats; attempted-check totals include exceptions. | `test_bug005_failed_module_is_not_no_finding`, all-status report comparison. |
| BUG-006 | Exit 2 takes precedence for errors, incomplete scans and report failures. Exit 1 covers confirmed/potential findings; only complete clean scans return 0. | `test_bug006_cli_exit_codes`, real CLI exits 0/1/2, report-write failure test. |
| BUG-007 | Canonical scheme/hostname/effective-port comparison; enabled endpoints preflighted before scanning; malformed or credential-bearing URLs refused. | Endpoint rejection matrix, preflight checks for all five modules, actual CLI zero-request rejection. |
| BUG-008 | Redirects default off; explicitly enabled hops validate destination before transmission, stop at the origin boundary, and cap at five followed redirects. | Destination matrix, real second-hop trap, loop bound, malformed Location and HTTP method tests. |
| BUG-009 | Added detector, transport, accounting, CLI, report and loopback integration regressions, including positive controls. | 121 added cases; final 128/128 passing. |
| BUG-010 | Microseconds plus UUID report identifier; exclusive creation prevents overwrite. JSON/Markdown share an identifier. | `test_bug010_same_instant_reports_are_unique`. |
| BUG-011 | Login success requires a nonempty structured credential field and no explicit failure. Error prose/keywords never prove success. Protected JSON error responses are rejected even with HTTP 200. | Keyword/error/empty-field matrix, structured-token positive control, HTTP 200 protected-error tests. |
| BUG-012 | Weak-login, protected and sensitive-data probes omit all configured headers. Fresh sessions ignore `.netrc` and environment proxies. | Header omission tests, session/environment test, real header-dependent protected resource. |
| BUG-013 | Reflection alone never sets `finding` or `vulnerable`; HTML reflection is potential pending browser verification. | `test_bug013_bug014_reflection_needs_html_and_never_confirms`, escaped-HTML control. |
| BUG-014 | Content-Type compared case-insensitively with parameters removed. JSON/plain reflection is no finding; HTML/XHTML potential; missing type inconclusive. | Content-type matrix in the reflection regression. |

## Change scope and compatibility

Changes cover the five Python detectors, shared outcome normalization, scanner accounting, transport boundaries, paired reports, CLI status, safe lab import, regression tests and documentation. Public `check`, `APIScanner`, report-generation and request-helper interfaces remain callable as before. `get_request_options` adds an optional flag. Result dictionaries retain existing keys and gain explicit outcome metadata. The security-related behavior changes and exit semantics are documented in the README.

The default payload lists, credential lists, rate maximum (20), threshold (10 seconds), delay (0.05 seconds), and timeout (10 seconds) remain unchanged. Unsuccessful rate probes stop earlier. No endpoint discovery, additional credentials, exploit validation or additional production probes were added.

## Experimental JavaScript assessment

Static inspection found no Python v1.1 parity: missing aggregate scan status/error accounting and exit control; automatic Axios redirects without origin enforcement; sensitive-field keyword matching; reflection treated as vulnerability; raw credential recording; JSON response type assumptions in SQL detection; and no reliable confirmed/potential distinction. The existing reporter test also appears to access `fs.promises` after importing `require('fs').promises`; runtime behavior is unverified. These are assessment findings, not claims of executed JavaScript tests. JavaScript source is unchanged and excluded from release acceptance.

## Remaining limitations and deployment gate

- Kali Python **3.14.7**, a fresh dependency install and integration with the preserved Kali repository remain unverified. Run the full staged procedure before promotion.
- Dependencies retain the existing lower-bound constraints rather than a locked environment. Record Kali's resolved versions and test results during deployment.
- SQL signatures, HTML reflection and bounded rate observations need manual verification. No browser execution, SQL exploit confirmation, or sustained rate-limit testing is performed.
- Populated sensitive field names are heuristic evidence of exposure, not verification that a credential is valid. Placeholder strings may still require operator review; non-JSON inspection is conservative.
- A successful protected-endpoint response depends on the operator correctly identifying the resource as protected and reviewing its response meaning. HTML login pages and application-specific denial conventions can require manual interpretation. Login checks recognize configured nonempty string credential fields, not arbitrary cookie-only authentication flows.
- No OpenAPI discovery or coverage guarantee. Empty cases, unexpected HTTP responses and incomplete bursts remain inconclusive.
- Same-origin enforcement is an HTTP origin boundary, not a same-path or DNS/IP pinning guarantee. All paths on that origin must be authorized. Proxy-dependent environments and environment-provided custom CA bundles are not supported by the direct-request policy.
- Report pairs use exclusive files, but a filesystem failure between writes can leave one partial/complete file. The CLI returns 2 on report errors; paired atomic publication is not implemented.
- No external service, external target, Kali install or remote deployment was tested or modified. JavaScript remains experimental and unaccepted.
