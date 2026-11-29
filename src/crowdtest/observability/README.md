# crowdtest observability

A one-container Grafana stack (Tempo, Loki, Prometheus) to look at crowdtest's traces.

Start it with `crowdtest grafana up` (needs Docker; the image comes from Docker Hub, or set `OTEL_LGTM_IMAGE` to a
copy on another registry). Stop it with `crowdtest grafana down`. Without the CLI:

    docker compose -p crowdtest-observability -f compose.yml up -d

Grafana is at http://localhost:3000 (admin / admin). Set `otlp_endpoint: http://localhost:4318` in `crowdtest.yaml`
and install the extra: `uv tool install '.[otel]'`.

Dashboard: Grafana -> Dashboards -> New -> Import -> upload `crowdtest-dashboard.json`. The `$label` box matches the run's
`--label` (a regex; `.*` shows every run). Or paste this into Explore (Tempo data source) to list the long steps:

    { resource.service.name = "crowdtest" && duration > 500ms }

Every step is a span, nested under its sequence. Spans from your app join the same trace only if the app is itself
OpenTelemetry-instrumented; otherwise you still see each step's timing, but nothing inside the app.
