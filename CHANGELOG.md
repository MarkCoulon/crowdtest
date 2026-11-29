# Changelog

## 0.2.0 (not released)

- Check pass, load ramp, report and comparison with an earlier run, from the `crowdtest` command.
- Sequences written as short Python functions (`get`, `post`, `submit`, `use`, `maybe`), with weights in `crowdtest.yaml`.
- `crowdtest init`, with starters for Django, FastAPI, Rails, Laravel and Express (`--framework`), and `docs/recipes.md`.
- `crowdtest doctor`: one line per setup check. `crowdtest demo`: a tiny local web app to try crowdtest on, installed with the package.
- N+1 detection on Postgres and MySQL/MariaDB. SQLite is not supported.
- Passive security checks, `user.headers` for token APIs, CSRF cookie echo for writes.
- Safety: every request and redirect hop is checked, and each host is resolved once, validated, and pinned for the connection (addresses expire after 60 s and are re-validated). Loopback, the Docker bridge and single-label hosts are allowed; other private hosts need `allow:` or `--i-know`. Redirects and form actions go only to the target or `allow:` hosts, tokens are not forwarded elsewhere, and query strings are stripped from errors and logs. 307/308 redirects to another origin drop the request body.
- `--baseline` gates the run: exit 1 for a broken sequence, a new finding at the `fail_on` level or worse, or a step with 3+ and over 10% more queries. `--update-baseline` saves the run as the baseline.
- Exit code 1 on findings at `fail_on` or worse (default `high`), a broken sequence, or a ramp that never held the limits or ended over them (`--ignore-load` skips the ramp rule). 130 on Ctrl-C or SIGTERM with a partial report.
- `think_max: 0` on its own means no think time.
- Debug log per run in `crowdtest-results/logs/`, `-v`/`-vv`, `--log-file`; no secrets in logs.
- Environment variables `CROWDTEST_TARGET`, `CROWDTEST_DATABASE`, `CROWDTEST_ACCOUNT_PASSWORD`, `CROWDTEST_OTLP_ENDPOINT` override the file; `.env.example` lists every variable. An unused `CROWDTEST_ACCOUNT_PASSWORD` warns, and `allow` entries must be bare hosts.
- Optional OpenTelemetry traces carrying only `crowdtest.*` attributes, and a one-container Grafana stack (`crowdtest grafana up`, image `grafana/otel-lgtm` 0.39.0, override with `OTEL_LGTM_IMAGE`) that binds Grafana and OTLP ports to 127.0.0.1 only (the login is admin / admin).
- Dependencies have upper bounds and `requests>=2.32.4`; the directly imported urllib3, gevent and greenlet are declared.
- Marked "Private :: Do Not Upload"; install docs use a clone, not a registry. CI token is read-only.
