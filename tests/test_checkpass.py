"""End-to-end tests for the check pass against the demo server."""

import unittest

from crowdtest.checkpass import run_check_pass
from crowdtest.config import AccountsConfig, Config
from crowdtest.demo import demo_server
from crowdtest.nplus1 import NPlusOne
from crowdtest.safety import SafetyRefusal
from crowdtest.sequences import Registry, SequenceError
from crowdtest.steps import get, maybe, submit, use


def make_registry() -> Registry:
    """login + browse (uses login, branches to deep) + crash (hits /error/) + broken (expects the wrong status)."""
    registry = Registry()

    @registry.sequence("login")
    def login(user) -> None:
        """Submit the login form."""
        submit("/login/", {"username": "user0", "password": "pw"})

    @registry.sequence("deep")
    def deep(user) -> None:
        """A branch page."""
        get("/slow/")

    @registry.sequence("browse")
    def browse(user) -> None:
        """Log in, list items, maybe go deeper."""
        use("login")
        get("/items/")
        maybe(0.01, "deep")

    @registry.sequence("crash")
    def crash(user) -> None:
        """Hit the error page and accept the 500."""
        get("/error/", expect=500)

    @registry.sequence("broken")
    def broken(user) -> None:
        """Expect a 200 from a page that does not exist."""
        get("/nope/", expect=200)

    return registry


class CheckPassTest(unittest.TestCase):
    """Steps, timings, findings and notes."""

    def test_end_to_end(self) -> None:
        """Every entry is played once, forced branches run, and findings and notes appear."""
        with demo_server() as base:
            config = Config(target=base, entries={"browse": 1, "crash": 1, "broken": 1})
            result = run_check_pass(config, make_registry())
        by_name = {step.name for step in result.steps}
        self.assertIn("deep: GET /slow/", by_name)
        self.assertIn("crash: GET /error/", by_name)
        self.assertEqual([step.name for step in result.steps if step.name.split(":")[0] in ("login", "browse", "deep")],
                         ["login: GET /login/", "login: POST /login/", "browse: GET /items/", "deep: GET /slow/"])
        self.assertTrue(all(step.queries is None for step in result.steps))
        timings = {timing.name for timing in result.sequences}
        self.assertTrue({"login", "browse", "crash", "deep"} <= timings)
        ids = {finding.id for finding in result.findings}
        self.assertIn("missing-header:content-security-policy", ids)
        self.assertIn("error-leak:stack-trace", ids)
        failed = [finding for finding in result.findings if finding.id.startswith("step-failed")]
        self.assertEqual([finding.id for finding in failed], ["step-failed:broken: GET /nope/"])
        self.assertEqual([finding.where for finding in failed], ["broken: GET /nope/"])
        self.assertIn("404", failed[0].message)

    def test_failure_names_the_sequence_the_step_ran_in(self) -> None:
        """A login that fails inside another entry is attributed to login and names the entry."""
        registry = make_registry()

        @registry.sequence("write")
        def write(user) -> None:
            """Use a login that expects the wrong status."""
            use("bad_login")

        @registry.sequence("bad_login")
        def bad_login(user) -> None:
            """Expect a 302 from a page that answers 404."""
            get("/nope/", expect=302)

        with demo_server() as base:
            result = run_check_pass(Config(target=base, entries={"write": 1}), registry)
        (finding,) = [item for item in result.findings if item.id.startswith("step-failed")]
        self.assertEqual(finding.where, "bad_login: GET /nope/")
        self.assertEqual(finding.severity, "high")
        self.assertIn("'bad_login' (inside write)", finding.message)

    def test_ignore_drops_findings(self) -> None:
        """Ids in config.ignore never appear."""
        with demo_server() as base:
            config = Config(target=base, entries={"crash": 1}, ignore=("error-leak:stack-trace",))
            result = run_check_pass(config, make_registry())
        self.assertNotIn("error-leak:stack-trace", {finding.id for finding in result.findings})

    def test_ignore_never_hides_step_failed(self) -> None:
        """A broken sequence is reported even when its id is in ignore."""
        with demo_server() as base:
            config = Config(target=base, entries={"broken": 1}, ignore=("step-failed:broken: GET /nope/",))
            result = run_check_pass(config, make_registry())
        self.assertEqual([finding.id for finding in result.findings if finding.id.startswith("step-failed")],
                         ["step-failed:broken: GET /nope/"])

    def test_failed_entry_does_not_stop_the_next(self) -> None:
        """Entries run in sorted order and a failed one does not stop the rest."""
        with demo_server() as base:
            result = run_check_pass(Config(target=base, entries={"broken": 1, "crash": 1}), make_registry())
        self.assertEqual([step.name for step in result.steps], ["broken: GET /nope/", "crash: GET /error/"])

    def test_failed_signup_stops_the_pass(self) -> None:
        """Nothing runs after a signup that failed."""
        registry = make_registry()

        @registry.sequence("signup")
        def signup(user) -> None:
            """Expect a page that does not exist."""
            get("/nope/", expect=200)

        with demo_server() as base:
            config = Config(target=base, entries={"crash": 1}, accounts=AccountsConfig(signup="signup"))
            result = run_check_pass(config, registry)
        self.assertEqual([finding.id for finding in result.findings if finding.id.startswith("step-failed")],
                         ["step-failed:signup: GET /nope/"])
        self.assertEqual([step.name for step in result.steps], ["signup: GET /nope/"])

    def test_ctrl_c_returns_partial_result_with_note(self) -> None:
        """Ctrl-C mid pass keeps what was recorded and adds a note."""
        registry = make_registry()

        @registry.sequence("stop")
        def stop(user) -> None:
            """Get a page, then get interrupted."""
            get("/")
            raise KeyboardInterrupt

        with demo_server() as base:
            result = run_check_pass(Config(target=base, entries={"stop": 1}), registry)
        self.assertIn("interrupted: partial results", result.notes)
        self.assertEqual([step.name for step in result.steps], ["stop: GET /"])

    def test_closed_port_gives_step_failed_and_returns(self) -> None:
        """No server at all: step-failed findings, no exception."""
        result = run_check_pass(Config(target="http://127.0.0.1:1", entries={"browse": 1, "crash": 1}), make_registry())
        self.assertEqual(sorted(finding.id for finding in result.findings if finding.id.startswith("step-failed")),
                         ["step-failed:crash: GET /error/", "step-failed:login: GET /login/"])
        self.assertTrue(all(step.status == 0 for step in result.steps))
        self.assertTrue(all("no response (" in finding.message for finding in result.findings if finding.id.startswith("step-failed")))

    def test_nplus1_counts_notes_and_failure(self) -> None:
        """Queries are counted per step, and a dead connection is a note not a crash."""
        class Fake:
            """A detector whose snapshots grow by 6 calls of one statement per request."""

            def __init__(self, fail_after: int | None = None) -> None:
                """Set when snapshot starts failing."""
                self.calls, self.reads, self.fail_after = 0, 0, fail_after


            def snapshot(self) -> dict:
                """Calls grow on every second read, so each request adds 6."""
                self.reads += 1
                if self.fail_after is not None and self.reads > self.fail_after:
                    raise RuntimeError("connection closed")
                self.calls += 3
                return {1: (self.calls, "select item")}

            measure = NPlusOne.measure
            noisy: set = set()

        with demo_server() as base:
            result = run_check_pass(Config(target=base, entries={"crash": 1}), make_registry(), nplus1=Fake())
            self.assertEqual([step.queries for step in result.steps], [3])
            stopped = run_check_pass(Config(target=base, entries={"crash": 1}), make_registry(), nplus1=Fake(fail_after=1))
        self.assertEqual([step.queries for step in stopped.steps], [None])
        self.assertTrue(any(note.startswith("N+1 check stopped: database connection failed (connection closed)")
                            for note in stopped.notes))

    def test_a_raising_sequence_is_named_in_the_error(self) -> None:
        """A bug in sequence code surfaces as a SequenceError that names the sequence and says to fix it."""
        registry = Registry()

        @registry.sequence("crash")
        def crash(user) -> None:
            """Raise a plain exception."""
            raise KeyError("boom")

        with demo_server() as base, self.assertRaisesRegex(SequenceError, "sequence 'crash' raised KeyError.*fix"):
            run_check_pass(Config(target=base, entries={"crash": 1}), registry)

    def test_refused_url_propagates(self) -> None:
        """A sequence that reaches a public address is stopped by the guard."""
        registry = Registry()

        @registry.sequence("leave")
        def leave(user) -> None:
            """Go to a public address."""
            get("http://8.8.8.8/")

        with demo_server() as base:
            with self.assertRaises(SafetyRefusal):
                run_check_pass(Config(target=base, entries={"leave": 1}), registry)

