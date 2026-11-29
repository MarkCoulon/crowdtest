"""Tests for the passive security checks on hand-built responses."""

import unittest

import requests
from urllib3._collections import HTTPHeaderDict
from urllib3.response import HTTPResponse

from crowdtest.passive import scan


def make_response(status: int = 200, headers: dict | None = None, body: str = "") -> requests.Response:
    """A requests.Response with the given status, headers and body."""
    response = requests.Response()
    response.status_code = status
    raw_headers = HTTPHeaderDict()
    for key, value in (headers or {}).items():
        for line in ([value] if isinstance(value, str) else value):
            raw_headers.add(key, line)
    response.raw = HTTPResponse(headers=raw_headers, preload_content=False)
    response.headers.update(headers or {})
    response._content = body.encode()
    return response


GOOD = {"Content-Security-Policy": "default-src 'self'", "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "same-origin", "X-Frame-Options": "DENY", "Strict-Transport-Security": "max-age=1"}


def ids(response: requests.Response, **options) -> set[str]:
    """Finding ids for one response."""
    return {finding.id for finding in scan([("step", response)], https=options.pop("https", False), **options)}


class PassiveTest(unittest.TestCase):
    """Each rule."""

    def test_missing_headers_and_hsts_only_on_https(self) -> None:
        """Missing headers are found; HSTS only counts on https."""
        self.assertIn("missing-header:content-security-policy", ids(make_response()))
        self.assertNotIn("missing-header:strict-transport-security", ids(make_response()))
        self.assertIn("missing-header:strict-transport-security", ids(make_response(), https=True))
        self.assertEqual(ids(make_response(headers=GOOD), https=True), set())

    def test_page_only_headers_are_not_demanded_of_json(self) -> None:
        """A JSON response needs no CSP, Referrer-Policy or X-Frame-Options, but still needs nosniff."""
        found = ids(make_response(headers={"Content-Type": "application/json"}))
        self.assertEqual(found, {"missing-header:x-content-type-options"})
        self.assertEqual(ids(make_response(status=204)), {"missing-header:x-content-type-options"})

    def test_ordinary_text_is_not_a_stack_trace(self) -> None:
        """A blog post that mentions DEBUG = True or a stack trace is not a leak."""
        self.assertNotIn("error-leak:stack-trace", ids(make_response(body="Set DEBUG = True. Stack trace: see below.")))
        self.assertIn("error-leak:stack-trace", ids(make_response(body="Traceback (most recent call last):")))

    def test_frame_ancestors_replaces_x_frame_options(self) -> None:
        """A CSP frame-ancestors rule is enough."""
        headers = dict(GOOD, **{"Content-Security-Policy": "frame-ancestors 'none'"})
        del headers["X-Frame-Options"]
        self.assertEqual(ids(make_response(headers=headers), https=True), set())

    def test_cookie_flags(self) -> None:
        """Session cookies need HttpOnly; Secure only on https; SameSite always."""
        response = make_response(headers=dict(GOOD, **{"Set-Cookie": "sessionid=1; Path=/"}))
        self.assertEqual(ids(response), {"cookie:sessionid:httponly", "cookie:sessionid:samesite"})
        self.assertIn("cookie:sessionid:secure", ids(response, https=True))
        plain = make_response(headers=dict(GOOD, **{"Set-Cookie": "theme=dark; SameSite=Lax"}))
        self.assertEqual(ids(plain), set())

    def test_session_cookie_names_match_whole_names(self) -> None:
        """A readable csrftoken or a name that only contains 'sid' is not a session cookie."""
        for name, flagged in (("csrftoken", False), ("XSRF-TOKEN", False), ("residual", False), ("theme_session", True),
                              ("PHPSESSID", True), ("connect.sid", True), ("sid", True)):
            response = make_response(headers=dict(GOOD, **{"Set-Cookie": f"{name}=1; SameSite=Lax"}))
            self.assertEqual("cookie:%s:httponly" % name in ids(response), flagged, name)

    def test_repeated_set_cookie_lines_are_all_read(self) -> None:
        """Two Set-Cookie headers are both checked."""
        response = make_response(headers=dict(GOOD, **{"Set-Cookie": ["sid=1; SameSite=Lax", "a=1"]}))
        self.assertEqual(ids(response), {"cookie:sid:httponly", "cookie:a:samesite"})

    def test_cors(self) -> None:
        """Wildcard origin with credentials is high; a reflected origin is no longer a rule."""
        headers = dict(GOOD, **{"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"})
        findings = scan([("s", make_response(headers=headers))], https=False)
        self.assertEqual([item.severity for item in findings if item.id == "cors:wildcard-credentials"], ["high"])
        reflected = make_response(headers=dict(GOOD, **{"Access-Control-Allow-Origin": "https://x.test",
                                                         "Access-Control-Allow-Credentials": "true"}))
        self.assertEqual(ids(reflected), set())

    def test_error_leaks(self) -> None:
        """Stack traces are high, any 5xx is medium."""
        findings = scan([("boom", make_response(500, GOOD, "Traceback (most recent call last):"))], https=False)
        severities = {item.id: item.severity for item in findings}
        self.assertEqual(severities, {"error-leak:stack-trace": "high", "error-leak:5xx": "medium"})
        self.assertEqual(findings[0].where, "boom")

    def test_leak_markers_are_specific(self) -> None:
        """A Java trace and the Laravel page count; a bare 'Whoops!' or 'at java.' in prose does not."""
        for body, leaked in (("boom\n\tat java.lang.Thread.run", True), ("Whoops, looks like something went wrong.", True),
                             ("Whoops! Try again", False), ("we look at java.com", False)):
            self.assertEqual("error-leak:stack-trace" in ids(make_response(headers=GOOD, body=body)), leaked, body)

    def test_version_leak(self) -> None:
        """A version number in Server or X-Powered-By is found."""
        found = ids(make_response(headers=dict(GOOD, **{"Server": "nginx/1.25.3", "X-Powered-By": "PHP"})))
        self.assertEqual(found, {"version-leak:server"})

    def test_once_per_id(self) -> None:
        """An id is reported once, at the first step that showed it."""
        findings = scan([("a", make_response()), ("b", make_response())], https=False)
        csp = [item for item in findings if item.id == "missing-header:content-security-policy"]
        self.assertEqual([item.where for item in csp], ["a"])
        self.assertTrue(csp[0].hint)



class BodyScanTests(unittest.TestCase):
    """Only text bodies are scanned."""

    def test_binary_bodies_are_not_scanned_but_text_bodies_are(self) -> None:
        """A stack-trace marker inside an image is ignored; the same text in html is a finding."""
        body = "Traceback (most recent call last)"
        self.assertNotIn("error-leak:stack-trace", ids(make_response(headers={"Content-Type": "image/png"}, body=body)))
        self.assertIn("error-leak:stack-trace", ids(make_response(headers={"Content-Type": "text/html; charset=utf-8"}, body=body)))
