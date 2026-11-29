"""Tests for logging: verbosity, and that secrets never reach a log."""

import tempfile
import unittest
from pathlib import Path

from crowdtest import logs, sequences
from crowdtest.checkpass import run_check_pass
from crowdtest.config import Config
from crowdtest.demo import demo_server
from crowdtest.safety import SafetyRefusal
from crowdtest.steps import get


class LogTests(unittest.TestCase):
    """Setup, cleanup and content."""

    def tearDown(self) -> None:
        """Close the handlers so no file stays open."""
        logs.close()

    def test_verbosity_levels_and_file_always_has_debug(self) -> None:
        """The console shows warnings, -v adds info, -vv adds debug; the file gets everything."""
        with tempfile.TemporaryDirectory() as folder:
            for verbose, shown in ((0, {"warn"}), (1, {"warn", "info"}), (2, {"warn", "info", "debug"})):
                path = logs.setup(verbose, Path(folder), str(Path(folder) / f"v{verbose}.log"))
                console = logs.logger.handlers[0]
                for name in ("warn", "info", "debug"):
                    level = {"warn": 30, "info": 20, "debug": 10}[name]
                    self.assertEqual(console.level <= level, name in shown, (verbose, name))
                logs.logger.debug("detail")
                logs.close()
                self.assertIn("detail", path.read_text())

    def test_an_unwritable_log_location_does_not_stop_the_run(self) -> None:
        """If the log file cannot be created, setup returns None and the run carries on."""
        with tempfile.TemporaryDirectory() as folder:
            blocker = Path(folder) / "file"
            blocker.write_text("x")
            self.assertIsNone(logs.setup(0, Path(folder), str(blocker / "sub" / "x.log")))

    def test_requests_are_logged_without_queries_credentials_or_tokens(self) -> None:
        """The debug log has method, path, status and timing, but no query string, userinfo or header values."""
        registry = sequences.Registry()

        @registry.sequence("main")
        def main(user) -> None:
            """Request a page with a secret in the query and in a header."""
            user.headers["Authorization"] = "Bearer HUNTER2"
            get("/slow/?token=HUNTER2")

        with tempfile.TemporaryDirectory() as folder, demo_server() as base:
            path = logs.setup(2, Path(folder), str(Path(folder) / "run.log"))
            run_check_pass(Config(target=base, entries={"main": 1}), registry)
            logs.close()
            text = path.read_text()
        self.assertIn("GET /slow/ -> 200", text)
        self.assertNotIn("HUNTER2", text)

    def test_refusal_names_the_step_and_crash_names_the_line(self) -> None:
        """A refusal says which step caused it, and a crashing sequence points at its own file and line."""
        registry = sequences.Registry()

        @registry.sequence("leave")
        def leave(user) -> None:
            """Ask for an address that is not local."""
            get("http://8.8.8.8/")

        @registry.sequence("crash")
        def crash(user) -> None:
            """Raise from the user's own code."""
            raise KeyError("boom")

        with demo_server() as base:
            with self.assertRaisesRegex(SafetyRefusal, r"refused at step 'leave: GET /'"):
                run_check_pass(Config(target=base, entries={"leave": 1}), registry)
            with self.assertRaisesRegex(sequences.SequenceError, r"\(at test_logs\.py:\d+\)"):
                run_check_pass(Config(target=base, entries={"crash": 1}), registry)
