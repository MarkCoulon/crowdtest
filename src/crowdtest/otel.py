"""OpenTelemetry tracing for crowdtest runs: client-side spans plus the W3C traceparent header for the target."""

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any

from crowdtest.config import Config
from crowdtest.safety import NO_PROXIES, container_hint, hide_credentials

DEFAULT_SAMPLE = {"check": 1.0, "ramp": 0.01}


class OtelMissing(Exception):
    """The opentelemetry packages are not installed."""

    def __init__(self) -> None:
        """Build the install hint."""
        super().__init__("tracing needs the otel extra: uv tool install '.[otel]'")


class Tracing:
    """A tracer plus the provider behind it; spans made here are the current span while their block runs."""
    # Attributes are crowdtest.* only, never user_id: those belong to the app's own telemetry, which crowdtest tests.

    def __init__(self, provider: Any) -> None:
        """Keep the provider and take its tracer."""
        self.provider = provider
        self.tracer = provider.get_tracer("crowdtest")
        self.user: ContextVar[str | None] = ContextVar("crowdtest_trace_user", default=None)

    @contextmanager
    def span(self, name: str, attributes: dict | None = None, *, client: bool = False) -> Iterator[Any]:
        """Run the block inside a new span that is current, and yield the span. client=True marks an outbound request."""
        from opentelemetry.trace import SpanKind
        if (user := self.user.get()) is not None:
            attributes = {**(attributes or {}), "crowdtest.user": user}
        kind = SpanKind.CLIENT if client else SpanKind.INTERNAL
        with self.tracer.start_as_current_span(name, attributes=attributes, kind=kind) as span:
            yield span

    @contextmanager
    def sequence(self, name: str, user: str) -> Iterator[Any]:
        """A span for one sequence, so its steps nest under it. The simulated user's name rides on every span inside."""
        token = self.user.set(user)
        try:
            with self.span(name, {"crowdtest.sequence": name}) as span:
                yield span
        finally:
            self.user.reset(token)

    def fail(self, span: Any, message: str) -> None:
        """Mark a span as failed with a message."""
        from opentelemetry.trace import Status, StatusCode
        span.set_status(Status(StatusCode.ERROR, message))

    def headers(self) -> dict:
        """The traceparent header for the current span; empty when there is none."""
        from opentelemetry.propagate import inject
        carrier: dict = {}
        inject(carrier)
        return carrier

    def shutdown(self) -> None:
        """Flush what is queued (waiting at most 5 s) and stop the exporter."""
        self.provider.force_flush(5000)
        self.provider.shutdown()


def check_available(config: Config) -> None:
    """Raise OtelMissing when tracing is on but the opentelemetry packages are not installed."""
    if config.otlp_endpoint is None:
        return
    try:
        import opentelemetry.exporter.otlp.proto.http.trace_exporter  # noqa: F401
        import opentelemetry.sdk.trace  # noqa: F401
    except ImportError:
        raise OtelMissing() from None


def _traces_url(endpoint: str) -> str:
    """The OTLP traces URL for an endpoint, adding /v1/traces unless it is already there."""
    url = endpoint.rstrip("/")
    return url if url.endswith("/v1/traces") else url + "/v1/traces"


def unreachable(endpoint: str) -> str | None:
    """None when something answers HTTP at the OTLP endpoint, otherwise one plain sentence saying what to do."""
    # A bare TCP connect is not enough: Docker's published ports accept connections even when nothing is behind them.
    import requests

    url = _traces_url(endpoint)
    try:
        requests.post(url, data=b"", headers={"Content-Type": "application/x-protobuf"}, timeout=3,
                      proxies=NO_PROXIES)
    except requests.RequestException as error:
        message = (f"nothing answers at otlp_endpoint {hide_credentials(endpoint)} ({type(error).__name__}). Is Grafana running? Start it with `crowdtest grafana up`. "
                   "If it is running, another program may hold that port: start Grafana with OTLP_HTTP_PORT=<free port> and change otlp_endpoint to match.")
        return message + container_hint(endpoint)
    return None


def start(config: Config, *, label: str, phase: str, exporter: Any = None) -> Tracing | None:
    """Start tracing to config.otlp_endpoint, or return None when no endpoint is set. Tests pass an exporter."""
    if config.otlp_endpoint is None:
        return None
    try:
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor
        from opentelemetry.sdk.trace.sampling import TraceIdRatioBased
        if exporter is None:
            from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    except ImportError:
        raise OtelMissing() from None
    rate = config.trace_sample if config.trace_sample is not None else DEFAULT_SAMPLE[phase]
    resource = Resource.create({"service.name": "crowdtest", "crowdtest.label": label, "crowdtest.phase": phase})
    provider = TracerProvider(resource=resource, sampler=TraceIdRatioBased(rate))
    if exporter is None:
        provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=_traces_url(config.otlp_endpoint), timeout=5)))
    else:
        provider.add_span_processor(SimpleSpanProcessor(exporter))
    return Tracing(provider)
