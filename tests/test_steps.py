"""Tests for steps, turns and entry picking, against a fake transport."""

import random
import unittest

from crowdtest.sequences import Registry
from crowdtest.steps import Response, SimUser, get, maybe, pick_entry, post, run_turn, submit, use

LOGIN_PAGE = """
<meta name="csrf-token" content="meta-token">
<form action="/login/" method="post">
<input type="hidden" name="csrfmiddlewaretoken" value="abc">
<input name="username"><input type="password" name="password"></form>
"""


class FakeTransport:
    """Serves canned responses by (method, path) and records every call."""

    def __init__(self, routes: dict | None = None) -> None:
        """Keep the routes; a missing route is a 200 with an empty body."""
        self.routes = routes or {}
        self.calls: list[dict] = []

    def send(self, method, path_or_url, *, name, data=None, json=None, headers=None, expected=()) -> Response:
        """Record the call and answer from the routes."""
        self.calls.append({"method": method, "path": path_or_url, "name": name, "data": data, "headers": headers})
        status, text = self.routes.get((method, path_or_url), (200, ""))
        return Response(status, text, {}, path_or_url)


def make_user() -> SimUser:
    """A user with a seeded rng."""
    return SimUser(0, "ann", "pw", random.Random(1))


def play(registry: Registry, transport: FakeTransport, name: str = "main", **options):
    """Run one turn of the named sequence."""
    return run_turn(registry, name, make_user(), transport, **options)


class StepsTest(unittest.TestCase):
    """Steps and turns."""

    def test_default_expect_and_failure(self) -> None:
        """200-399 passes; 404 ends the turn with the failed step named."""
        registry = Registry()

        @registry.sequence("main")
        def main(user) -> None:
            """Two gets."""
            get("/ok/")
            get("/missing/")

        result = play(registry, FakeTransport({("GET", "/missing/"): (404, "")}))
        self.assertFalse(result.ok)
        self.assertEqual(result.failed_step, "main: GET /missing/")

    def test_expect_tuple(self) -> None:
        """A deliberate 403 or 404 passes when listed."""
        registry = Registry()

        @registry.sequence("main")
        def main(user) -> None:
            """Expect a refusal."""
            get("/secret/", expect=(403, 404))

        self.assertTrue(play(registry, FakeTransport({("GET", "/secret/"): (404, "")})).ok)

    def test_expect_matches_first_status_after_redirect(self) -> None:
        """expect=302 passes when the redirect landed below 400, and fails for a form re-shown with 200 or a broken landing page."""
        registry = Registry()

        @registry.sequence("main")
        def main(user) -> None:
            """Post to a login that redirects."""
            post("/login/", {}, expect=302)

        class Redirecting(FakeTransport):
            """Answers with a final status and the status before the redirect."""

            def __init__(self, final: int, first: int | None) -> None:
                """Keep the two statuses."""
                super().__init__()
                self.final, self.first = final, first

            def send(self, method, path_or_url, **kwargs) -> Response:
                """Return the canned redirect outcome."""
                return Response(self.final, "", {}, path_or_url, self.first)

        self.assertTrue(play(registry, Redirecting(200, 302)).ok)
        self.assertFalse(play(registry, Redirecting(200, None)).ok)
        self.assertFalse(play(registry, Redirecting(404, 302)).ok)
        self.assertTrue(play(registry, Redirecting(302, None)).ok)

    def test_links_in_page_order_without_repeats(self) -> None:
        """links() returns anchor hrefs as written, once each, and filters by pattern."""
        page = Response(200, '<a href="/b/1/">x</a><a name="y">z</a><a href="/a/">a</a><a href="/b/1/">again</a>'
                             '<link href="/css"><a href="https://other.test/b/2/">o</a>', {}, "/")
        self.assertEqual(page.links(), ["/b/1/", "/a/", "https://other.test/b/2/"])
        self.assertEqual(page.links(r"^/b/\d+/$"), ["/b/1/"])

    def test_names_strip_ids_and_use_the_inner_sequence(self) -> None:
        """Ids become {id}, a given name wins, and used steps carry their own sequence name."""
        registry = Registry()

        @registry.sequence("inner")
        def inner(user) -> None:
            """Inner step."""
            get("/items/42/?page=2")

        @registry.sequence("main")
        def main(user) -> None:
            """Outer steps."""
            get("/items/42/comments/7")
            post("/x/", {"a": "1"}, name="custom")
            use("inner")

        transport = FakeTransport()
        self.assertTrue(play(registry, transport).ok)
        self.assertEqual([call["name"] for call in transport.calls],
                         ["main: GET /items/{id}/comments/{id}", "main: POST custom", "inner: GET /items/{id}/"])

    def test_user_headers_and_step_headers_are_sent(self) -> None:
        """user.headers go on every request and a step's own headers win."""
        registry = Registry()

        @registry.sequence("main")
        def main(user) -> None:
            """Send a token on every request."""
            user.headers["Authorization"] = "Bearer abc"
            get("/api/")
            get("/api/", headers={"Authorization": "Bearer other"})

        transport = FakeTransport()
        self.assertTrue(play(registry, transport).ok)
        self.assertEqual([call["headers"] for call in transport.calls], [{"Authorization": "Bearer abc"}, {"Authorization": "Bearer other"}])

    def test_submit_end_to_end(self) -> None:
        """The login page is fetched, hidden fields kept, set values overlaid, csrf header sent."""
        registry = Registry()

        @registry.sequence("main")
        def main(user) -> None:
            """Log in."""
            submit("/login/", set={"username": user.username, "password": user.password}, expect=302)

        transport = FakeTransport({("GET", "/login/"): (200, LOGIN_PAGE), ("POST", "/login/"): (302, "")})
        self.assertTrue(play(registry, transport).ok)
        posted = transport.calls[1]
        self.assertEqual(posted["data"], {"csrfmiddlewaretoken": "abc", "username": "ann", "password": "pw"})
        self.assertEqual(posted["headers"], {"X-CSRF-Token": "meta-token"})
        self.assertEqual(posted["name"], "main: POST /login/")

    def test_submit_unknown_field_ends_turn_with_real_names(self) -> None:
        """A typo in set ends the turn with the field names listed."""
        registry = Registry()

        @registry.sequence("main")
        def main(user) -> None:
            """Typo."""
            submit("/login/", set={"usrname": "x"})

        result = play(registry, FakeTransport({("GET", "/login/"): (200, LOGIN_PAGE)}))
        self.assertFalse(result.ok)
        self.assertIn("username", result.error)

    def test_submit_action_is_resolved_against_the_final_page_url(self) -> None:
        """After an off-host redirect a relative action lands off-host."""
        class Redirected(FakeTransport):
            """Answers the page as if it had been redirected to another host."""

            def send(self, method, path_or_url, **options) -> Response:
                """Serve the login page from the other host."""
                super().send(method, path_or_url, **options)
                return Response(200, LOGIN_PAGE, {}, "https://off.example/start/")

        registry = Registry()

        @registry.sequence("main")
        def main(user) -> None:
            """Submit a form."""
            submit("/login/")

        transport = Redirected()
        play(registry, transport)
        self.assertEqual(transport.calls[-1]["path"], "https://off.example/login/")

    def test_submit_get_form_replaces_the_action_query(self) -> None:
        """A GET form's fields replace the action's own query."""
        registry = Registry()

        @registry.sequence("main")
        def main(user) -> None:
            """Search."""
            submit("/s/", set={"q": "a b"})

        page = '<form action="/search/?old=1" method="get"><input name="q"></form>'
        transport = FakeTransport({("GET", "/s/"): (200, page)})
        play(registry, transport)
        self.assertEqual(transport.calls[1]["path"], "/search/?q=a+b")

    def test_on_sequence_reports_nested_sequences(self) -> None:
        """Entry and used sequences each report once, and a failing step reports ok False."""
        registry = Registry()

        @registry.sequence("login")
        def login(user) -> None:
            """Log in."""
            get("/login/")

        @registry.sequence("browse")
        def browse(user) -> None:
            """Log in, then browse."""
            use("login")
            get("/missing/")

        reports = []
        play(registry, FakeTransport({("GET", "/missing/"): (404, "")}), "browse",
             on_sequence=lambda name, seconds, ok: reports.append((name, seconds, ok)))
        self.assertEqual([(name, ok) for name, _, ok in reports], [("login", True), ("browse", False)])
        self.assertTrue(all(seconds >= 0 for _, seconds, _ in reports))

    def test_killed_turn_reports_no_sequence(self) -> None:
        """GreenletExit and Ctrl-C mid-sequence are not sequence failures; a plain exception still is."""
        from gevent import GreenletExit

        for error, expected in ((GreenletExit(), []), (KeyboardInterrupt(), []), (RuntimeError("x"), [("main", False)])):
            registry = Registry()

            @registry.sequence("main")
            def main(user, error=error) -> None:
                """Stop the way the run was told to."""
                raise error

            reports = []
            try:
                play(registry, FakeTransport({}), on_sequence=lambda name, seconds, ok, reports=reports: reports.append((name, ok)))
            except BaseException:
                pass
            self.assertEqual(reports, expected, repr(error))

    def test_other_exceptions_propagate(self) -> None:
        """A bug in user code is loud."""
        registry = Registry()

        @registry.sequence("main")
        def main(user) -> None:
            """Buggy."""
            raise KeyError("bug")

        with self.assertRaises(KeyError):
            play(registry, FakeTransport())

    def test_depth_cap_and_unknown_sequence(self) -> None:
        """A loop stops at depth 10; an unknown name is a TurnError result."""
        registry = Registry()

        @registry.sequence("main")
        def main(user) -> None:
            """Loops on itself."""
            use("main")

        self.assertIn("deeper than 10", play(registry, FakeTransport()).error)
        self.assertIn("no sequence named", play(registry, FakeTransport(), "ghost").error)

    def test_maybe_forced_and_random(self) -> None:
        """force_branches always runs it; otherwise the seeded rng decides."""
        registry = Registry()

        @registry.sequence("branch")
        def branch(user) -> None:
            """The optional part."""
            get("/branch/")

        @registry.sequence("main")
        def main(user) -> None:
            """Maybe branch."""
            maybe(0.5, "branch")

        forced = FakeTransport()
        play(registry, forced, force_branches=True)
        self.assertEqual(len(forced.calls), 1)
        expected = random.Random(1).random() < 0.5
        random_run = FakeTransport()
        play(registry, random_run)
        self.assertEqual(len(random_run.calls), int(expected))

    def test_maybe_rejects_bad_chance(self) -> None:
        """A chance outside (0, 1] ends the turn with an error."""
        registry = Registry()

        @registry.sequence("main")
        def main(user) -> None:
            """Bad chance."""
            maybe(0, "main")

        self.assertIn("chance", play(registry, FakeTransport()).error)

    def test_pick_entry_is_deterministic_and_weighted(self) -> None:
        """The same seed picks the same entry; a zero-ish weight is almost never chosen."""
        entries = {"b": 1, "a": 1000}
        self.assertEqual(pick_entry(random.Random(3), entries), pick_entry(random.Random(3), entries))
        picks = {pick_entry(random.Random(seed), entries) for seed in range(20)}
        self.assertEqual(picks, {"a"})

    def test_response_json(self) -> None:
        """json() parses the text."""
        self.assertEqual(Response(200, '{"a": 1}', {}, "/").json(), {"a": 1})

