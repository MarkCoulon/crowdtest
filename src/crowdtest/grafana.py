"""`crowdtest grafana up|down`: the bundled local Grafana stack for looking at traces."""

import importlib.resources
import os
import subprocess
import sys

from crowdtest.safety import in_docker

# Always named: a COMPOSE_PROJECT_NAME in the environment would otherwise put this stack in your app's project,
# where `docker compose up --remove-orphans` for the app would delete it.
PROJECT = "crowdtest-observability"


def grafana_url() -> str:
    """Where Grafana is on this machine: GRAFANA_PORT if set, else 3000."""
    return f"http://localhost:{os.environ.get('GRAFANA_PORT', '3000')}"


def grafana_command(action: str) -> int:
    """Run docker compose up or down on the bundled observability stack."""
    compose = importlib.resources.files("crowdtest") / "observability" / "compose.yml"
    command = ["docker", "compose", "-p", PROJECT, "-f", str(compose), *(["up", "-d"] if action == "up" else ["down"])]
    try:
        completed = subprocess.run(command)
    except FileNotFoundError:
        print("docker was not found; install Docker and make sure `docker` is on your PATH.", file=sys.stderr)
        return 3
    if completed.returncode != 0:
        if action == "up":
            print("If the image could not be pulled (for example Docker Hub is blocked), point OTEL_LGTM_IMAGE at a copy "
                  "on a registry you can reach: OTEL_LGTM_IMAGE=<registry>/grafana/otel-lgtm:0.39.0 crowdtest grafana up",
                  file=sys.stderr)
        return 3
    if action == "up":
        host = "host.docker.internal" if in_docker() else "localhost"
        print(f"Grafana {grafana_url()} (login admin/admin)")
        print(f"Add this line to crowdtest.yaml:  otlp_endpoint: http://{host}:{os.environ.get('OTLP_HTTP_PORT', '4318')}")
        print("If a port is already used on your machine, set GRAFANA_PORT / OTLP_HTTP_PORT to free ones and run this again.")
        print("traces need the otel extra: uv tool install '.[otel]'")
    return 0
