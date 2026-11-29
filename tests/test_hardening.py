"""Tests for off-origin refusal, private-host gating, escaping and query scrubbing."""

import unittest
import unittest.mock

import requests

from crowdtest import prepare
from crowdtest.report import _cell
from crowdtest.safety import SafetyRefusal, check_url
from crowdtest.transport import HttpTransport


def allow_all(url: str) -> None:
    """A guard that accepts everything."""


class ScriptedSession:
    """Records requests and answers each from a list of (status, location) pairs, then 200."""

    cookies = requests.cookies.RequestsCookieJar()

    def __init__(self, *answers: tuple[int, str | None]) -> None:
        """Keep the answers."""
        self.answers = list(answers)
        self.sent: list[tuple[str, dict]] = []

    def request(self, method, url, **kwargs):
        """Record the call and answer."""
        self.sent.append((url, kwargs))
        status, location = self.answers.pop(0) if self.answers else (200, None)
        reply = requests.Response()
        reply.status_code = status
        if location:
            reply.headers["Location"] = location
        reply._content = b""
        return reply


class OffOriginTests(unittest.TestCase):
    """Nothing leaves the target host unless allow: says so."""

    def test_redirect_to_a_private_host_is_refused(self) -> None:
        """A 302 to http://10.1.2.3/admin is not followed."""
        session = ScriptedSession((302, "http://10.1.2.3/admin"))
        with self.assertRaises(SafetyRefusal):
            HttpTransport(session, "http://app.test:8000", allow_all).send("GET", "/x", name="x")
        self.assertEqual(len(session.sent), 1)

    def test_hostile_form_action_never_gets_the_password(self) -> None:
        """A POST to an absolute off-host action sends nothing."""
        session = ScriptedSession()
        with self.assertRaises(SafetyRefusal):
            HttpTransport(session, "http://app.test:8000", allow_all).send(
                "POST", "http://10.1.2.3:9000/x", name="login", data={"password": "s3cret"})
        self.assertEqual(session.sent, [])

    def test_allowed_host_is_followed(self) -> None:
        """A host listed in allow: may be redirected to."""
        session = ScriptedSession((302, "http://sso.test/login"))
        response = HttpTransport(session, "http://app.test:8000", allow_all, allow=["SSO.test"]).send("GET", "/x", name="x")
        self.assertEqual((response.status, len(session.sent)), (200, 2))

    def test_same_host_other_port_is_followed(self) -> None:
        """The target host on another port is still the target."""
        session = ScriptedSession((302, "http://app.test:9000/y"))
        self.assertEqual(HttpTransport(session, "http://app.test:8000", allow_all).send("GET", "/x", name="x").status, 200)


class PrivateGateTests(unittest.TestCase):
    """RFC1918 hosts beyond loopback, the docker bridge and compose names need allow:."""

    def check(self, host: str, address: str, allow=()) -> None:
        """check_url for a host that resolves to the address."""
        with unittest.mock.patch("crowdtest.safety._addresses", return_value=[address]):
            check_url(f"http://{host}/", allow=allow)

    def test_shared_internal_hosts_need_allow(self) -> None:
        """A dotted name or a 10.x / 192.168.x literal is refused unless allowed."""
        for host, address in (("shared.internal", "10.5.5.5"), ("10.1.2.3", "10.1.2.3"), ("192.168.1.5", "192.168.1.5")):
            with self.assertRaisesRegex(SafetyRefusal, "allow:"):
                self.check(host, address)
            self.check(host, address, allow=[host])

    def test_local_shapes_pass(self) -> None:
        """Loopback, the docker bridge range, compose names and host.docker.internal pass."""
        for host, address in (("localhost", "127.0.0.1"), ("172.18.0.2", "172.18.0.2"), ("web", "10.0.0.5"),
                              ("host.docker.internal", "192.168.65.254")):
            self.check(host, address)

    def test_6to4_and_nat64_refused_even_when_allowed(self) -> None:
        """2002::/16 and 64:ff9b::/96 can embed a metadata address."""
        for address in ("2002:a9fe:a9fe::1", "64:ff9b::a9fe:a9fe"):
            with self.assertRaises(SafetyRefusal):
                self.check("x.test", address, allow=["x.test"])

    def test_i_know_flag_allows_the_target(self) -> None:
        """--i-know adds the target host to allow."""
        config = prepare.confirm_target(unittest.mock.Mock(target="http://shared.internal:8000", allow=("a",)), True)
        self.assertEqual(config, ("a", "shared.internal"))
        self.assertEqual(prepare.confirm_target(unittest.mock.Mock(target="http://x", allow=("a",)), False), ("a",))

    def test_otlp_warning(self) -> None:
        """A public OTLP host is warned about; loopback is not."""
        with unittest.mock.patch("crowdtest.safety._addresses", return_value=["8.8.8.8"]):
            self.assertIn("leave this machine", prepare.otlp_warning("http://collector.example.com:4318"))
        self.assertIsNone(prepare.otlp_warning("http://localhost:4318"))


class EscapeAndScrubTests(unittest.TestCase):
    """Target-derived text cannot become a link or tag, and tokens leave error text."""

    def test_cell_escapes_links_and_tags(self) -> None:
        """Brackets and angle brackets are neutralised."""
        text = _cell("[click](https://evil) <img src=//evil/x>")
        self.assertNotIn("<", text)
        self.assertTrue(text.startswith("\\[click]"))

    def test_hints_and_notes_use_cell(self) -> None:
        """A hostile hint and note render escaped."""
        from crowdtest.report import render_markdown
        from tests.test_report import sample_report
        report = sample_report()
        report["check"]["findings"] = [{"id": "x:y", "severity": "high", "where": "a", "message": "m", "hint": "<img src=//evil/x>"}]
        report["check"]["notes"] = ["<img src=//evil/n>"]
        self.assertNotIn("<img", render_markdown(report))

    def test_query_string_removed_from_error_text(self) -> None:
        """A requests error keeps the path but not the token."""
        class Failing:
            """Raises the way urllib3 words a connection failure."""

            cookies = requests.cookies.RequestsCookieJar()

            def request(self, *args, **kwargs):
                """Raise with the URL in the text."""
                raise requests.ConnectionError("Max retries exceeded with url: /p?token=abc123 (Caused by X)")

        response = HttpTransport(Failing(), "http://app.test", allow_all).send("GET", "/p?token=abc123", name="x")
        self.assertNotIn("abc123", response.text)
        self.assertNotIn("abc123", response.url)
        self.assertIn("/p", response.text)
