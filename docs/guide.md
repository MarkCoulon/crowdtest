# Guide

Setup details that the README leaves out: Docker, environment variables, CI, logs and traces.

## Testing an app in Docker

Start your app as usual (`docker compose up`). crowdtest does not build or start it. It only sends HTTP requests, so point
`target` at the port your compose file publishes:

    target: http://localhost:8000      # compose has "8000:8000" under ports

- crowdtest on your machine, app in compose: `http://localhost:<published port>`.
- crowdtest itself in a container: `localhost` is that container. Use the compose service name (`http://web:8000`) on a shared
  compose network, or `http://host.docker.internal:<port>` for a port published on your machine.
- The accounts your sequences log in with must already exist in the app (see `accounts`).
- For the N+1 check, publish the database port and set `database:`.

## Environment variables

Deployment values and secrets can come from the environment instead of the file. Copy `.env.example` to `.env` (gitignored),
fill it in and export it (`set -a; . ./.env; set +a`). crowdtest reads real environment variables and does not load `.env` itself.

| variable | replaces or controls |
|---|---|
| `CROWDTEST_TARGET` | `target` |
| `CROWDTEST_DATABASE` | `database` (its password stays out of the file) |
| `CROWDTEST_ACCOUNT_PASSWORD` | `accounts.password` |
| `CROWDTEST_OTLP_ENDPOINT` | `otlp_endpoint` |
| `OTEL_LGTM_IMAGE`, `GRAFANA_PORT`, `OTLP_GRPC_PORT`, `OTLP_HTTP_PORT` | the `crowdtest grafana up` stack: its image and ports, all bound to 127.0.0.1 |

## In CI

    - run: docker compose up -d
    - run: uvx --from './path/to/crowdtest-clone[postgres]' crowdtest run --quick --label ${{ github.sha }}
    - uses: actions/upload-artifact@v4
      if: always()
      with: {name: crowdtest, path: crowdtest-results/}

The step fails on exit 1 (findings at `fail_on` or worse, or a broken sequence). Use `--wait 120` if the app is slow to start.

## Logs and errors

Every `check`, `load` and `run` writes a debug log to `crowdtest-results/logs/crowdtest-<date>-<time>.log` and prints its path
after the report. The log has the phases, each request in the check pass (method, path, status, time) and every failed step. It
never holds query strings, credentials, headers or bodies, and passwords in the config are masked. crowdtest never deletes log
files; clear the folder when you like.

- `-v` also shows progress on screen, `-vv` shows every request. `--log-file FILE` writes the log to FILE instead.
- Errors say what is wrong and how to fix it. `--debug` adds the Python traceback; an unexpected error also puts it in the log.
- A crashing sequence names its file and line, and a blocked request names the step that made it.

## Traces

With `otlp_endpoint` set, crowdtest sends one client span per step and per sequence (service `crowdtest`, attributes
`crowdtest.*`) and a W3C `traceparent` header on every request. If your app is instrumented with OpenTelemetry, its spans join
the same trace. crowdtest never adds attributes that an app would use, such as `user_id`, so a missing `user_id` on the app's
spans means the app's own telemetry is not doing its job. Traces need the `otel` extra.

`crowdtest grafana up` starts a one-container Grafana stack (`src/crowdtest/observability/`) from the `grafana/otel-lgtm`
image, pinned to a release tag. Set `OTEL_LGTM_IMAGE` to use a mirror or another tag. `crowdtest grafana down` stops it.
