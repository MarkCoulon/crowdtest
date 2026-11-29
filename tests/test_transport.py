"""Tests for HttpTransport against the demo server."""

import unittest
import unittest.mock

import requests

from crowdtest.demo import demo_server
from crowdtest.safety import SafetyRefusal
from crowdtest.steps import body_text
from crowdtest.transport import HttpTransport, _becomes_get


def allow_all(url: str) -> None:
    """A guard that accepts everything."""


class FakeLocustResponse:
    """A stand-in for Locust's catch_response object."""

    def __init__(self, status_code: int, error: Exception | None) -> None:
        """Keep the status and error."""
        self.status_code = status_code
        self.error = error
        self.outcome = ""

    def __enter__(self) -> "FakeLocustResponse":
        """Enter the with block."""
        return self

    def __exit__(self, *args) -> None:
        """Leave the with block."""

    def success(self) -> None:
        """Record a success."""
        self.outcome = "success"

    def failure(self, message: str) -> None:
        """Record a failure."""
        self.outcome = "failure"
        self.message = message


class TransportTest(unittest.TestCase):
    """Redirects, guard, cookies and observer."""

    def test_relative_path_join_and_get(self) -> None:
        """A relative path is joined to the target."""
        with demo_server() as base:
            response = HttpTransport(requests.Session(), base, allow_all).send("GET", "/slow/", name="slow")
        self.assertEqual((response.status, response.text), (200, "slow"))
        self.assertEqual(response.url, f"{base}/slow/")

    def test_tokens_are_not_sent_to_another_host_after_a_redirect(self) -> None:
        """A redirect to a different host gets neither your headers nor the CSRF echo; the same host still does."""
        sent = []

        class RedirectSession:
            """Answers 307 to another host once, then 200, and records the headers of each request."""

            cookies = requests.cookies.RequestsCookieJar()

            def request(self, method, url, **kwargs):
                """Record the call and answer."""
                sent.append((url, kwargs["headers"]))
                reply = requests.Response()
                reply.status_code = 307 if len(sent) == 1 else 200
                if len(sent) == 1:
                    reply.headers["Location"] = "http://other.test:9/x"
                reply._content = b""
                return reply

        session = RedirectSession()
        session.cookies.set("csrftoken", "tok")
        HttpTransport(session, "http://app.test:8000", allow_all, allow=["other.test"]).send("POST", "/go", name="go", json={}, headers={"Authorization": "Bearer S"})
        self.assertEqual(sent[0][1], {"Authorization": "Bearer S", "X-CSRFToken": "tok"})
        self.assertIsNone(sent[1][1])

    def test_malformed_redirect_location_is_a_failed_step_not_a_crash(self) -> None:
        """A Location requests cannot parse comes back as status 0 with the reason."""
        class BadLocationSession:
            """Answers 302 with a Location that cannot be parsed."""

            cookies = requests.cookies.RequestsCookieJar()

            def request(self, method, url, **kwargs):
                """Raise the way requests does when it reads the Location."""
                raise ValueError("Invalid IPv6 URL")

        response = HttpTransport(BadLocationSession(), "http://app.test:8000", allow_all).send("GET", "/x", name="x")
        self.assertEqual((response.status, response.text), (0, "Invalid IPv6 URL"))

    def test_environment_proxy_is_ignored(self) -> None:
        """HTTP_PROXY must not capture traffic to a local target."""
        with demo_server() as base, unittest.mock.patch.dict("os.environ", {"HTTP_PROXY": "http://127.0.0.1:9", "http_proxy": "http://127.0.0.1:9"}):
            response = HttpTransport(requests.Session(), base, allow_all).send("GET", "/slow/", name="slow")
        self.assertEqual(response.status, 200)

    def test_csrf_cookie_is_sent_back_as_a_header_on_writes(self) -> None:
        """A write carries the csrftoken cookie as X-CSRFToken; a read does not."""
        sent = []
        with demo_server() as base:
            session = requests.Session()
            session.cookies.set("csrftoken", "tok")
            transport = HttpTransport(session, base, allow_all, observer=lambda name, raw: sent.append(raw.request.headers.get("X-CSRFToken")))
            transport.send("POST", "/nope/", name="write", json={})
            transport.send("GET", "/slow/", name="read")
        self.assertEqual(sent, ["tok", None])

    def test_xsrf_cookie_is_echoed_in_its_own_header(self) -> None:
        """An XSRF-TOKEN cookie (Laravel, Angular, Rails style) comes back as X-XSRF-TOKEN, and a step's own value wins."""
        sent = []
        with demo_server() as base:
            session = requests.Session()
            session.cookies.set("XSRF-TOKEN", "tok")
            transport = HttpTransport(session, base, allow_all, observer=lambda name, raw: sent.append(raw.request.headers.get("X-XSRF-TOKEN")))
            transport.send("POST", "/nope/", name="write", json={})
            transport.send("POST", "/nope/", name="write", json={}, headers={"X-XSRF-TOKEN": "mine"})
        self.assertEqual(sent, ["tok", "mine"])

    def test_binary_bodies_are_not_decoded(self) -> None:
        """A non-text content type gives an empty text, so no charset guessing on big downloads."""
        raw = requests.Response()
        raw._content = b"\x89PNG" * 1000
        raw.headers["Content-Type"] = "image/png"
        self.assertEqual(body_text(raw), "")
        raw.headers["Content-Type"] = "application/json; charset=utf-8"
        raw._content = b"{}"
        self.assertEqual(body_text(raw), "{}")

    def test_post_redirect_becomes_get_and_cookie_persists(self) -> None:
        """A 302 after POST turns into GET, and the session cookie opens /items/."""
        with demo_server() as base:
            transport = HttpTransport(requests.Session(), base, allow_all)
            body = {"csrf": "csrf-demo-token", "username": "user0", "password": "pw"}
            login = transport.send("POST", "/login/", name="login", data=body)
            self.assertEqual((login.status, login.url), (200, f"{base}/items/"))
            self.assertEqual(login.first_status, 302)
            self.assertEqual(transport.send("GET", "/items/", name="items").status, 200)

    def test_guard_sees_every_hop(self) -> None:
        """The guard is called for the first URL and each redirect."""
        seen = []
        with demo_server() as base:
            HttpTransport(requests.Session(), base, seen.append).send("GET", "/items/", name="items")
        self.assertEqual(seen, [f"{base}/items/", f"{base}/login/"])

    def test_guard_sees_off_target_urls_in_any_spelling(self) -> None:
        """Absolute, mixed-case and protocol-relative paths reach the guard before anything is sent."""
        seen = []

        def refuse(url: str) -> None:
            """Record the url and refuse it."""
            seen.append(url)
            raise SafetyRefusal("no")

        transport = HttpTransport(requests.Session(), "http://127.0.0.1:9", refuse)
        for path in ("https://other.example/x", "HTTP://Other.example/y", "//evil.com/z"):
            with self.assertRaises(SafetyRefusal):
                transport.send("GET", path, name="x")
        self.assertEqual(seen, ["https://other.example/x", "http://Other.example/y", "http://evil.com/z"])

    def test_guard_refusal_stops_the_request(self) -> None:
        """A guard that raises means nothing is sent."""
        def refuse(url: str) -> None:
            """Always refuse."""
            raise SafetyRefusal("no")

        observed = []
        transport = HttpTransport(requests.Session(), "http://127.0.0.1:9", refuse, observer=lambda *args: observed.append(args))
        with self.assertRaises(SafetyRefusal):
            transport.send("GET", "/", name="x")
        self.assertEqual(observed, [])

    def test_observer_sees_every_hop(self) -> None:
        """The observer gets the step name and each raw hop."""
        hops = []
        with demo_server() as base:
            HttpTransport(requests.Session(), base, allow_all,
                          observer=lambda name, response: hops.append((name, response.status_code))).send("GET", "/items/", name="items")
        self.assertEqual(hops, [("items", 302), ("items", 200)])

    def test_network_error_becomes_status_zero(self) -> None:
        """A closed port returns Response(0) instead of raising."""
        response = HttpTransport(requests.Session(), "http://127.0.0.1:1", allow_all).send("GET", "/", name="x")
        self.assertEqual((response.status, response.url), (0, "http://127.0.0.1:1/"))
        self.assertTrue(response.text)

    def test_malformed_urls_fail_the_step_instead_of_raising(self) -> None:
        """A bad path or a bad redirect Location gives Response(0), so one sequence cannot crash a run."""
        class Raw:
            """A 302 whose Location cannot be parsed."""

            status_code, text, headers = 302, "", {"Location": "http://[::1/"}

        class Session:
            """Always answers with the bad redirect."""

            def request(self, *args, **kwargs) -> Raw:
                """Return the bad redirect."""
                return Raw()

        transport = HttpTransport(Session(), "http://127.0.0.1:1", allow_all)
        for path in ("/start", "http://[::1"):
            self.assertEqual(transport.send("GET", path, name="x").status, 0, path)

    def test_redirect_method_rules(self) -> None:
        """303 goes to GET except HEAD; 301/302 only change POST; 307/308 keep the method."""
        expected = {(303, "POST"): True, (303, "PUT"): True, (303, "HEAD"): False, (302, "POST"): True,
                    (301, "POST"): True, (302, "PUT"): False, (301, "DELETE"): False, (307, "POST"): False,
                    (308, "POST"): False}
        self.assertEqual({key: _becomes_get(*key) for key in expected}, expected)

    def test_locust_mark_treats_status_zero_as_failure(self) -> None:
        """Status 0 and 4xx fail in Locust; 2xx succeeds."""
        for status, error, outcome in ((0, ConnectionError("down"), "failure"), (0, None, "failure"),
                                       (404, None, "failure"), (200, None, "success")):
            raw = FakeLocustResponse(status, error)
            HttpTransport._mark(raw, ())
            self.assertEqual(raw.outcome, outcome)
        expected_404 = FakeLocustResponse(404, None)
        HttpTransport._mark(expected_404, (404,))
        self.assertEqual(expected_404.outcome, "success")
        self.assertEqual(FakeLocustResponse(0, None).error, None)




class RedirectBodyTests(unittest.TestCase):
    """A 307/308 keeps the method, so the body must stay on the origin it was meant for."""

    def send_through(self, location: str) -> list[dict]:
        """POST a json body to a target that answers 307 to location once; return the kwargs of each request."""
        sent = []

        class Session:
            """Records each request and redirects the first."""

            cookies = requests.cookies.RequestsCookieJar()

            def request(self, method, url, **kwargs):
                """Record and answer."""
                sent.append(kwargs)
                reply = requests.Response()
                reply.status_code = 307 if len(sent) == 1 else 200
                reply.headers["Location"] = location
                reply._content = b""
                return reply

        HttpTransport(Session(), "http://app.test:8000", allow_all, allow=["other.test"]).send("POST", "/go", name="go", json={"password": "pw"})
        return sent

    def test_cross_origin_307_drops_the_body(self) -> None:
        """The password in the json body is not resent to another host."""
        sent = self.send_through("http://other.test:9/x")
        self.assertEqual(sent[0]["json"], {"password": "pw"})
        self.assertIsNone(sent[1]["json"])

    def test_same_origin_307_keeps_the_body(self) -> None:
        """A redirect inside the same origin still carries the body."""
        self.assertEqual(self.send_through("/elsewhere")[1]["json"], {"password": "pw"})
