"""The HTTP transport: sends one step, follows redirects by hand and guards every hop."""

import time
from collections.abc import Callable, Iterable
from typing import Any
from urllib.parse import urljoin, urlsplit

import requests

from crowdtest import logs
from crowdtest.otel import Tracing
from crowdtest.safety import NO_PROXIES, SafetyRefusal, pin_connections, scrub_query
from crowdtest.steps import Response, body_text

MAX_HOPS = 10
CSRF_COOKIES = {"csrftoken": "X-CSRFToken", "XSRF-TOKEN": "X-XSRF-TOKEN"}  # Django; Laravel, Angular, Rails and similar


def _becomes_get(status: int, method: str) -> bool:
    """Whether a redirect turns the method into GET, as requests does."""
    if status == 303:
        return method != "HEAD"
    return status in (301, 302) and method == "POST"


class HttpTransport:
    """Sends steps with a requests session (or Locust's HttpSession)."""
    # Redirects are followed here so the guard sees every hop; a network error returns Response(0, ...) instead of raising.

    def __init__(self, session: requests.Session, target: str, guard: Callable[[str], None], *,
                 verify: bool = True, locust: bool = False, timeout: float = 30.0,
                 observer: Callable[[str, requests.Response], None] | None = None,
                 tracing: Tracing | None = None, allow: Iterable[str] = ()) -> None:
        """Keep the session and settings, and pin connections to the addresses the guard validated."""
        pin_connections()
        self.session = session
        self.target = target
        self.guard = guard
        self.verify = verify
        self.locust = locust
        self.timeout = timeout
        self.observer = observer
        self.tracing = tracing
        self.hosts = {(urlsplit(target).hostname or "").lower(), *(host.lower() for host in allow)}

    def send(self, method: str, path_or_url: str, *, name: str, data: dict | None = None,
             json: Any = None, headers: dict | None = None, expected: tuple = ()) -> Response:
        """Send a step and return the final response after redirects. With tracing on, the step is a span."""
        try:
            url = urljoin(self.target, path_or_url)
            path = urlsplit(url).path
        except ValueError as error:
            return Response(0, f"not a valid URL: {scrub_query(repr(path_or_url))} ({scrub_query(str(error))})",
                            {}, scrub_query(path_or_url))
        if self.tracing is None:
            return self._send(method, url, name, data, json, headers, expected)
        # Path only: the query, body, cookies and auth headers never go into a span.
        attributes = {"crowdtest.http.method": method, "crowdtest.url.path": path, "crowdtest.sequence": name.split(": ", 1)[0]}
        with self.tracing.span(name, attributes, client=True) as span:
            response = self._send(method, url, name, data, json, headers, expected)
            span.set_attribute("crowdtest.http.status_code", response.status)
            if response.status == 0:
                self.tracing.fail(span, response.text)
            return response

    def _send(self, method: str, url: str, name: str, data: dict | None, json: Any,
              headers: dict | None, expected: tuple) -> Response:
        """Send, follow up to MAX_HOPS redirects (guarding each URL first) and turn a network error into Response(0, ...)."""
        first, first_status = url, None
        first_origin = urlsplit(url)[:2]
        try:
            for hop in range(MAX_HOPS + 1):
                self._check_hop(url)
                same_origin = urlsplit(url)[:2] == first_origin  # a redirect to another host must not receive your tokens
                own = headers if same_origin else None
                hop_headers = {**(own or {}), **self.tracing.headers()} if self.tracing else own
                if same_origin:
                    hop_headers = self._with_csrf(method, hop_headers)
                kwargs: dict[str, Any] = {"data": data, "json": json, "headers": hop_headers, "verify": self.verify,
                                          "timeout": self.timeout, "allow_redirects": False, "proxies": NO_PROXIES}
                if self.locust:
                    kwargs.update(name=name if hop == 0 else f"{name} (redirect)", catch_response=True)
                started = time.perf_counter()
                raw = self.session.request(method, url, **kwargs)
                if self.locust:  # the ramp makes thousands of requests; Locust's own stats cover those
                    self._mark(raw, expected)
                else:
                    logs.logger.debug("%s %s -> %s in %.0f ms", method, urlsplit(url).path or "/", raw.status_code, (time.perf_counter() - started) * 1000)
                if self.observer:
                    self.observer(name, raw)
                location = raw.headers.get("Location")
                if raw.status_code not in (301, 302, 303, 307, 308) or not location:
                    return Response(raw.status_code, body_text(raw), dict(raw.headers), url, first_status)
                first_status = first_status or raw.status_code
                if _becomes_get(raw.status_code, method):
                    method, data, json = "GET", None, None
                try:
                    url = urljoin(url, location)
                except ValueError as error:
                    raise requests.exceptions.InvalidURL(f"bad redirect Location {location!r} ({error})") from error
                if urlsplit(url)[:2] != first_origin:  # 307/308 keep the method, but a body must not leave the origin
                    data = json = None
            raise requests.TooManyRedirects(f"more than {MAX_HOPS} redirects from {first}")
        except SafetyRefusal:  # a ValueError too, but it must stop the run
            raise
        except (requests.RequestException, ValueError) as error:  # ValueError: requests cannot parse a bad redirect Location
            if not self.locust:
                logs.logger.debug("%s %s -> no response: %s", method, urlsplit(first).path or "/", scrub_query(str(error)))
            return Response(0, scrub_query(str(error)), {}, scrub_query(first))

    def _check_hop(self, url: str) -> None:
        """Run the safety guard on one URL, and refuse a host that is neither the target nor in allow: (an off-host redirect or form action)."""
        self.guard(url)
        if (urlsplit(url).hostname or "").lower() not in self.hosts:
            raise SafetyRefusal(f"'{scrub_query(url)}' is not the target host or in allow:, so it is not requested (an off-host redirect or form action).")

    def _with_csrf(self, method: str, headers: dict | None) -> dict | None:
        """For a write, echo a known CSRF cookie in its usual header (as a browser script would), unless the step set that header."""
        if method in ("GET", "HEAD", "OPTIONS"):
            return headers
        added = {}
        for cookie, header in CSRF_COOKIES.items():
            if header in (headers or {}):
                continue
            try:
                token = self.session.cookies.get(cookie)
            except requests.cookies.CookieConflictError:  # same cookie name for two hosts: send none
                continue
            if token:
                added[header] = token
        return {**(headers or {}), **added} if added else headers

    @staticmethod
    def _mark(raw: Any, expected: tuple) -> None:
        """Tell Locust whether this hop counted as a success (1 to 399, or a status the step expects) or a failure."""
        with raw:
            if raw.status_code == 0:
                raw.failure(str(raw.error) or "no response")
            elif raw.status_code < 400 or raw.status_code in expected:
                raw.success()
            else:
                raw.failure(f"status {raw.status_code}")
