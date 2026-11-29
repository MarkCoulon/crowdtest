"""Tests for tracing: start-up, span shape, traceparent on every hop, and the shipped Grafana files."""

import builtins
import json
import socket
import unittest
from pathlib import Path
from unittest import mock

import requests
import yaml
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from crowdtest import otel
from crowdtest.checkpass import run_check_pass
from crowdtest.config import Config
from crowdtest.demo import demo_server
from crowdtest.sequences import Registry
from crowdtest.steps import SimUser, get, run_turn, use
from crowdtest.transport import HttpTransport

OBSERVABILITY = Path(otel.__file__).parent / "observability"


def make_config(**changes) -> Config:
    """A config with an OTLP endpoint unless changes say otherwise."""
    values = {"target": "http://x", "entries": {"home": 1}, "otlp_endpoint": "http://localhost:4318"}
    return Config(**{**values, **changes})


def make_tracing(phase: str = "check", **changes) -> tuple[otel.Tracing, InMemorySpanExporter]:
    """A Tracing wired to an in-memory exporter."""
    exporter = InMemorySpanExporter()
    return otel.start(make_config(**changes), label="rel-1", phase=phase, exporter=exporter), exporter


def allow_all(url: str) -> None:
    """A guard that accepts everything."""


class StartTest(unittest.TestCase):
    """start() choices."""

    def test_none_without_endpoint(self) -> None:
        """No endpoint means no tracing."""
        self.assertIsNone(otel.start(make_config(otlp_endpoint=None), label="x", phase="check"))

    def test_sample_defaults_and_override(self) -> None:
        """Check samples everything, ramp 1 percent, and trace_sample wins."""
        self.assertEqual(make_tracing("check")[0].provider.sampler.rate, 1.0)
        self.assertEqual(make_tracing("ramp")[0].provider.sampler.rate, 0.01)
        self.assertEqual(make_tracing("ramp", trace_sample=0.5)[0].provider.sampler.rate, 0.5)

    def test_missing_extra(self) -> None:
        """A failed opentelemetry import becomes OtelMissing."""
        real_import = builtins.__import__

        def fake_import(name, *args, **kwargs):
            """Refuse opentelemetry imports."""
            if name.startswith("opentelemetry"):
                raise ImportError(name)
            return real_import(name, *args, **kwargs)

        with mock.patch("builtins.__import__", fake_import):
            with self.assertRaisesRegex(otel.OtelMissing, "otel extra"):
                otel.start(make_config(), label="x", phase="check")


class CheckAvailableTest(unittest.TestCase):
    """check_available() and the endpoint and flush details."""

    def test_check_available(self) -> None:
        """No endpoint is a no-op; a missing package raises OtelMissing."""
        otel.check_available(make_config(otlp_endpoint=None))
        otel.check_available(make_config())
        real_import = builtins.__import__

        def fake_import(name, *args, **kwargs):
            """Refuse opentelemetry imports."""
            if name.startswith("opentelemetry"):
                raise ImportError(name)
            return real_import(name, *args, **kwargs)

        with mock.patch("builtins.__import__", fake_import):
            otel.check_available(make_config(otlp_endpoint=None))
            with self.assertRaises(otel.OtelMissing):
                otel.check_available(make_config())

    def test_endpoint_suffix_not_doubled(self) -> None:
        """An endpoint already ending in /v1/traces is used as given."""
        for given in ("http://c:4318", "http://c:4318/", "http://c:4318/v1/traces"):
            with mock.patch("opentelemetry.exporter.otlp.proto.http.trace_exporter.OTLPSpanExporter") as exporter:
                otel.start(make_config(otlp_endpoint=given), label="x", phase="check")
            self.assertEqual(exporter.call_args.kwargs["endpoint"], "http://c:4318/v1/traces")

    def test_shutdown_flush_is_bounded(self) -> None:
        """shutdown() waits at most 5000 ms for the flush."""
        provider = mock.Mock()
        otel.Tracing(provider).shutdown()
        provider.force_flush.assert_called_once_with(5000)


class SpanTest(unittest.TestCase):
    """What the spans look like."""

    def test_sequence_parents_steps_and_resource(self) -> None:
        """A nested sequence span parents the step spans; the resource carries label and phase."""
        tracing, exporter = make_tracing()
        registry = Registry()

        @registry.sequence("inner")
        def inner(user) -> None:
            """Fetch the slow page."""
            get("/slow/")

        @registry.sequence("outer")
        def outer(user) -> None:
            """Fetch home, then use inner."""
            get("/")
            use("inner")

        with demo_server() as base:
            transport = HttpTransport(requests.Session(), base, allow_all, tracing=tracing)
            user = SimUser(0, None, None, mock.Mock())
            run_turn(registry, "outer", user, transport, sequence_span=tracing.sequence)
        spans = {span.name: span for span in exporter.get_finished_spans()}
        outer_span, inner_span = spans["outer"], spans["inner"]
        home, slow = spans["outer: GET /"], spans["inner: GET /slow/"]
        self.assertEqual(home.parent.span_id, outer_span.context.span_id)
        self.assertEqual(inner_span.parent.span_id, outer_span.context.span_id)
        self.assertEqual(slow.parent.span_id, inner_span.context.span_id)
        self.assertEqual(slow.attributes["crowdtest.sequence"], "inner")
        self.assertEqual(slow.attributes["crowdtest.http.status_code"], 200)
        self.assertEqual(dict(outer_span.resource.attributes)["crowdtest.label"], "rel-1")
        self.assertEqual(dict(outer_span.resource.attributes)["crowdtest.phase"], "check")

    def test_traceparent_on_every_hop_and_no_secrets(self) -> None:
        """Both hops of a redirect carry traceparent; the query, body and cookies stay out of spans."""
        tracing, exporter = make_tracing()
        seen: list[dict] = []
        with demo_server() as base:
            transport = HttpTransport(requests.Session(), base, allow_all, tracing=tracing,
                                      observer=lambda name, raw: seen.append(dict(raw.request.headers)))
            transport.send("GET", "/items/?token=secret", name="s: GET /items/", headers={"Cookie": "other=hush"})
        self.assertEqual(len(seen), 2)
        self.assertTrue(all(headers["traceparent"].startswith("00-") for headers in seen))
        self.assertEqual(len({headers["traceparent"] for headers in seen}), 1)
        text = repr([(span.name, dict(span.attributes)) for span in exporter.get_finished_spans()])
        self.assertEqual(exporter.get_finished_spans()[0].attributes["crowdtest.url.path"], "/items/")
        for secret in ("secret", "hush"):
            self.assertNotIn(secret, text)

    def test_user_attribute_kinds_and_no_app_attribute_names(self) -> None:
        """Spans carry crowdtest.user, steps are CLIENT and sequences INTERNAL, and no span uses an app's user attribute."""
        from opentelemetry.trace import SpanKind
        tracing, exporter = make_tracing()
        registry = Registry()

        @registry.sequence("home")
        def home(user) -> None:
            """Fetch home."""
            get("/")

        with demo_server() as base:
            transport = HttpTransport(requests.Session(), base, allow_all, tracing=tracing)
            run_turn(registry, "home", SimUser(3, None, None, mock.Mock()), transport, sequence_span=tracing.sequence)
            run_turn(registry, "home", SimUser(0, "ann", "pw", mock.Mock()), transport, sequence_span=tracing.sequence)
        spans = exporter.get_finished_spans()
        self.assertEqual([span.attributes["crowdtest.user"] for span in spans], ["user-3", "user-3", "ann", "ann"])
        self.assertEqual([span.kind for span in spans], [SpanKind.CLIENT, SpanKind.INTERNAL] * 2)
        for span in spans:
            self.assertFalse({"user_id", "enduser.id", "user.id"} & set(span.attributes))

    def test_failure_sets_error_status(self) -> None:
        """A network error gives status 0 and an error span."""
        tracing, exporter = make_tracing()
        transport = HttpTransport(requests.Session(), "http://127.0.0.1:1", allow_all, tracing=tracing, timeout=1)
        self.assertEqual(transport.send("GET", "/", name="s: GET /").status, 0)
        self.assertFalse(exporter.get_finished_spans()[0].status.is_ok)

    def test_headers_empty_without_span(self) -> None:
        """No current span means no traceparent."""
        self.assertEqual(make_tracing()[0].headers(), {})

    def test_check_pass_traces(self) -> None:
        """run_check_pass with tracing makes sequence and step spans."""
        tracing, exporter = make_tracing()
        registry = Registry()

        @registry.sequence("home")
        def home(user) -> None:
            """Fetch home."""
            get("/")

        with demo_server() as base:
            run_check_pass(make_config(target=base), registry, tracing=tracing)
        self.assertEqual({span.name for span in exporter.get_finished_spans()}, {"home", "home: GET /"})


class ShippedFilesTest(unittest.TestCase):
    """The Grafana stack files parse."""

    def test_compose(self) -> None:
        """compose.yml has the one service with the expected ports."""
        compose = yaml.safe_load((OBSERVABILITY / "compose.yml").read_text())
        service = compose["services"]["crowdtest-lgtm"]
        container_ports = {port.rsplit(":", 1)[1] for port in service["ports"]}
        self.assertEqual(container_ports, {"3000", "4317", "4318"})
        self.assertIn("${OTLP_HTTP_PORT:-4318}", service["ports"][2])
        self.assertEqual(service["restart"], "unless-stopped")

    def test_dashboard(self) -> None:
        """The dashboard is valid JSON with the crowdtest uid."""
        dashboard = json.loads((OBSERVABILITY / "crowdtest-dashboard.json").read_text())
        self.assertEqual(dashboard["uid"], "crowdtest")



class ReachabilityTests(unittest.TestCase):
    """The OTLP endpoint is checked before the run."""

    def test_closed_port_is_reported_with_the_fix(self) -> None:
        """A port nothing listens on gives one sentence that names the fix."""
        message = otel.unreachable("http://127.0.0.1:1")
        self.assertIn("crowdtest grafana up", message)

    def test_a_server_that_answers_http_is_fine(self) -> None:
        """Any HTTP answer, even a 404, means something is listening."""
        with demo_server() as base:
            self.assertIsNone(otel.unreachable(base))

    def test_a_port_that_accepts_but_never_answers_is_reported(self) -> None:
        """A listener that takes the connection and stays silent (like an empty Docker port) is not reachable."""
        with socket.socket() as silent:
            silent.bind(("127.0.0.1", 0))
            silent.listen()
            with mock.patch("requests.post", side_effect=requests.ReadTimeout):
                self.assertIn("nothing answers", otel.unreachable(f"http://127.0.0.1:{silent.getsockname()[1]}"))


class ReachabilityMessageTests(unittest.TestCase):
    """The unreachable message never prints a password."""

    def test_credentials_in_the_endpoint_are_hidden(self) -> None:
        """A user:password@ endpoint is not printed in the warning."""
        self.assertNotIn("hunter2", otel.unreachable("http://user:hunter2@127.0.0.1:1"))
