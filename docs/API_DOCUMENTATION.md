# Python API documentation

The maintained entry point is `src/python/main.py`. Add `src/python` to the import path for programmatic use.

- `core.config_loader.load_config(config_path=None)` returns defaults merged with YAML overrides.
- `core.scanner.APIScanner(target_url, config)` validates the base URL and all enabled endpoint origins. `run_scan()` returns `target`, UTC `timestamp`, scan `status`, `vulnerabilities`, and `summary`.
- Each `vulnerabilities.<module>.check(target_url, config)` retains its signature and returns `name`, `description`, `severity`, `finding`, `results`, plus `status`, `potential_finding`, `inconclusive`, `error_count`.
- `core.outcomes.finalize_check(result)` normalizes row outcomes and computes check metadata. `finding`/`vulnerable` are true only for confirmed evidence. Error status takes display priority while other flags remain independently available.
- `core.utils.build_url(base_url, endpoint='')` preserves base-relative endpoint paths and rejects cross-origin destinations with `RequestBlockedError`.
- `core.utils.make_api_request(...)` preserves its call signature, defaults redirects to false, returns response metadata or a sanitized `error` dictionary, and marks policy refusals with `blocked: true`. Enabled redirects are manually validated before each hop. Sessions disable environment authentication/proxies and are fresh per call.
- `core.utils.get_request_options(config, unauthenticated=False)` adds the optional unauthenticated flag. In that mode all configured headers are omitted, except the scanner User-Agent.
- `core.reporter.generate_report(scan_results, output_dir='reports')` returns `{'json': path, 'markdown': path}`. It writes a redacted copy with unique paired filenames, using exclusive creation; write failures propagate to callers. The CLI catches write failures and exits 2.

Summary `checks_run` counts attempted enabled checks, `findings` counts checks with confirmed evidence, `potential_findings` counts checks with potential evidence, `inconclusive` counts checks with inconclusive rows (or no cases), and `errors` counts failed requests plus module exceptions. These counts can overlap for mixed checks. Scan status is `error`, then `inconclusive`, then `findings`, otherwise `completed`; no checks means `inconclusive`.

See [README](../README.md) for status and exit-code contracts. The experimental JavaScript API is separate and has no v1.1 parity guarantee.
