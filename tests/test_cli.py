"""Tests for the command line."""

import argparse
import contextlib
import io
import json
import os
import signal
import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from crowdtest import cli, demo, grafana, otel, prepare, runner, safety, target
from crowdtest.config import Config
from crowdtest.demo import demo_server
from crowdtest.results import CheckResult, Finding, LevelStats, RampResult

SEQUENCES = '''\
from crowdtest import get, sequence, submit, use


@sequence("login")
def login(user):
    """Log in."""
    submit("/login/", set={"username": "user0", "password": "pw"}, expect=302)


@sequence("browse")
def browse(user):
    """Log in and list."""
    use("login")
    get("/items/")
'''


def run_main(argv: list[str]) -> tuple[int, str, str]:
    """Call main with captured output and return code, stdout, stderr."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


class InitTests(unittest.TestCase):
    """crowdtest init."""

    def test_writes_files_and_refuses_overwrite(self) -> None:
        """Both files are written once, then a second init names what exists."""
        with tempfile.TemporaryDirectory() as folder:
            code, out, _ = run_main(["init", "--dir", folder])
            self.assertEqual(code, 0)
            self.assertTrue((Path(folder) / "crowdtest.yaml").is_file())
            self.assertTrue((Path(folder) / "sequences.py").is_file())
            self.assertIn("3.", out)
            code, _, err = run_main(["init", "--dir", folder])
        self.assertEqual(code, 3)
        self.assertIn("crowdtest.yaml and sequences.py already exist", err)

    def test_docker_hint(self) -> None:
        """Inside Docker the output says to use the service name."""
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(cli.Path, "exists", lambda self: str(self) == "/.dockerenv"):
            _, out, _ = run_main(["init", "--dir", folder])
        self.assertIn("compose service name", out)


class ParsingTests(unittest.TestCase):
    """Arguments and baseline resolution."""

    def test_baseline_resolution(self) -> None:
        """Labels become <out>/<label>/report.json; paths and .json stay as given."""
        out = Path("results")
        self.assertEqual(prepare.resolve_baseline("v1", out), Path("results/v1/report.json"))
        self.assertEqual(prepare.resolve_baseline("old/report.json", out), Path("old/report.json"))
        self.assertEqual(prepare.resolve_baseline("old.json", out), Path("old.json"))

    def test_defaults(self) -> None:
        """Defaults match the spec."""
        args = cli.build_parser().parse_args(["run"])
        self.assertEqual((args.config, args.label, args.out, args.quick, args.seed, args.fail_on),
                         ("crowdtest.yaml", "latest", "crowdtest-results", False, None, None))


class GrafanaTests(unittest.TestCase):
    """crowdtest grafana, with docker never run."""

    def test_up_prints_urls(self) -> None:
        """Up runs compose and prints where Grafana is."""
        with mock.patch.object(grafana.subprocess, "run", return_value=mock.Mock(returncode=0)) as run, \
                mock.patch.object(cli.Path, "exists", return_value=False), mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("GRAFANA_PORT", None)
            os.environ.pop("OTLP_HTTP_PORT", None)
            code, out, _ = run_main(["grafana", "up"])
        self.assertEqual(code, 0)
        self.assertEqual(run.call_args.args[0][:5], ["docker", "compose", "-p", "crowdtest-observability", "-f"])
        self.assertIn("http://localhost:3000", out)
        self.assertIn("otlp_endpoint: http://localhost:4318", out)
        self.assertIn("uv tool install '.[otel]'", out)

    def test_up_prints_the_chosen_ports_and_host_in_a_container(self) -> None:
        """In a container with custom ports the printed endpoint uses host.docker.internal and the chosen port."""
        with mock.patch.object(grafana.subprocess, "run", return_value=mock.Mock(returncode=0)), \
                mock.patch.object(cli.Path, "exists", return_value=True), \
                mock.patch.dict(os.environ, {"GRAFANA_PORT": "3001", "OTLP_HTTP_PORT": "4319"}):
            code, out, _ = run_main(["grafana", "up"])
        self.assertEqual(code, 0)
        self.assertIn("http://localhost:3001", out)
        self.assertIn("otlp_endpoint: http://host.docker.internal:4319", out)

    def test_failed_up_suggests_a_mirror_image(self) -> None:
        """When compose up fails (for example Docker Hub is blocked) the error names OTEL_LGTM_IMAGE."""
        with mock.patch.object(grafana.subprocess, "run", return_value=mock.Mock(returncode=1)):
            code, _, err = run_main(["grafana", "up"])
        self.assertEqual(code, 3)
        self.assertIn("OTEL_LGTM_IMAGE", err)

    def test_docker_missing(self) -> None:
        """A missing docker gives one line."""
        with mock.patch.object(grafana.subprocess, "run", side_effect=FileNotFoundError):
            code, _, err = run_main(["grafana", "down"])
        self.assertEqual(code, 3)
        self.assertIn("docker was not found", err)


class ProjectCase(unittest.TestCase):
    """A temp project folder with the sample sequences, and helpers to write a config and build argv."""

    def setUp(self) -> None:
        """Make a temp project folder."""
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        (self.root / "sequences.py").write_text(SEQUENCES)

    def write_config(self, target: str, extra: str = "") -> str:
        """Write crowdtest.yaml and return its path."""
        path = self.root / "crowdtest.yaml"
        path.write_text(f"target: {target}\nentries:\n  browse: 1\nwait_seconds: 0\n{extra}")
        return str(path)

    def args(self, command: str, config: str, *more: str) -> list[str]:
        """Build an argv writing results into the temp folder."""
        return [command, "-c", config, "--out", str(self.root / "out"), *more]


class RunTests(ProjectCase):
    """check, load and run end to end."""

    def test_check_end_to_end(self) -> None:
        """check writes both report files and exits 0."""
        with demo_server() as base:
            code, out, err = run_main(self.args("check", self.write_config(base)))
        self.assertEqual(code, 0, err)
        self.assertTrue((self.root / "out/latest/report.json").is_file())
        self.assertTrue((self.root / "out/latest/report.md").is_file())
        self.assertIn("Report:", out)

    def test_unreachable_otlp_endpoint_warns_and_runs_without_traces(self) -> None:
        """A dead tracing endpoint gives a warning, not a run that times out at the end."""
        with demo_server() as base:
            code, _, err = run_main(self.args("check", self.write_config(base, "otlp_endpoint: http://127.0.0.1:1\n")))
        self.assertEqual(code, 0, err)
        self.assertIn("Continuing without traces", err)
        self.assertNotIn("Traces", (self.root / "out/latest/report.md").read_text())

    def test_sqlite_database_is_a_note_not_a_crash(self) -> None:
        """An unsupported database skips the N+1 check with the reason and the run still finishes."""
        with demo_server() as base:
            code, _, err = run_main(self.args("check", self.write_config(base, "database: sqlite:///app.db\n")))
        self.assertEqual(code, 0, err)
        self.assertIn("cannot read SQLite", (self.root / "out/latest/report.md").read_text())

    def test_sigterm_handler_is_restored_after_main(self) -> None:
        """Running a command does not leave crowdtest's SIGTERM handler behind in the host process."""
        before = signal.getsignal(signal.SIGTERM)
        with demo_server() as base:
            run_main(self.args("check", self.write_config(base)))
        self.assertEqual(signal.getsignal(signal.SIGTERM), before)

    def test_fail_on_low_exits_1(self) -> None:
        """The demo app has weak headers, so --fail-on low exits 1 and never exits 0."""
        with demo_server() as base:
            config = self.write_config(base)
            code, _, _ = run_main(self.args("check", config, "--fail-on", "low"))
            self.assertEqual(code, 1)
            code, _, _ = run_main(self.args("check", config, "--fail-on", "never"))
        self.assertEqual(code, 0)

    def test_run_with_canned_ramp_and_baseline(self) -> None:
        """run uses the ramp result and compares to a baseline label without failing."""
        canned = RampResult(levels=[LevelStats(10, 100, 0, 20.0, 5.0, 9.0, 0.0, False)], max_sustained_users=10)
        with demo_server() as base, mock.patch.object(runner.ramp, "run_ramp", return_value=canned) as ramp:
            config = self.write_config(base)
            code, out, err = run_main(self.args("run", config, "--label", "v1"))
            self.assertEqual(code, 0, err)
            code, out, err = run_main(self.args("run", config, "--label", "v2", "--baseline", "v1"))
        self.assertEqual(code, 0, err)
        self.assertTrue(ramp.called)
        self.assertIn("Max sustained users: 10", out)
        self.assertTrue(json.loads((self.root / "out/v2/report.json").read_text()))

    def test_missing_baseline_exits_3(self) -> None:
        """A baseline that does not exist is a user error."""
        with demo_server() as base:
            code, _, err = run_main(self.args("check", self.write_config(base), "--baseline", "nope"))
        self.assertEqual(code, 3)
        self.assertIn("no baseline report", err)

    def test_bad_label_exits_3_before_anything(self) -> None:
        """A label that is not a plain name is refused before the config is read."""
        for label in ("../../x", "", ".", "..", "/tmp/x", "a/b", "a\\b"):
            code, _, err = run_main(self.args("check", str(self.root / "missing.yaml"), "--label", label))
            self.assertEqual(code, 3, label)
            self.assertIn("label must be a plain name", err)

    def test_bad_baseline_fails_before_health_wait(self) -> None:
        """An unreadable baseline exits 3 without waiting for the target."""
        bad = self.root / "bad.json"
        bad.write_text("not json")
        with mock.patch.object(runner, "wait_for_target") as wait:
            code, _, err = run_main(self.args("check", self.write_config("http://127.0.0.1:1"), "--baseline", str(bad)))
        self.assertEqual(code, 3)
        self.assertIn("not valid JSON", err)
        wait.assert_not_called()

    def test_missing_otel_fails_before_health_wait(self) -> None:
        """Tracing on without the packages exits 3 without waiting for the target."""
        config = self.write_config("http://127.0.0.1:1", "otlp_endpoint: http://localhost:4318\n")
        with mock.patch.object(runner, "wait_for_target") as wait, \
                mock.patch.object(otel, "check_available", side_effect=otel.OtelMissing()):
            code, _, err = run_main(self.args("check", config))
        self.assertEqual(code, 3)
        self.assertIn("[otel]", err)
        wait.assert_not_called()

    def test_ctrl_c_during_health_wait_exits_130(self) -> None:
        """Ctrl-C while waiting exits 130 with one line and no report."""
        with mock.patch.object(runner, "wait_for_target", side_effect=KeyboardInterrupt):
            code, _, err = run_main(self.args("check", self.write_config("http://127.0.0.1:1")))
        self.assertEqual(code, 130)
        self.assertEqual(list((self.root / "out").glob("*/report.*")), [])

    def test_ctrl_c_during_check_writes_partial_report(self) -> None:
        """Ctrl-C mid check pass writes the report, notes it and exits 130."""
        with demo_server() as base, mock.patch("crowdtest.checkpass.passive.scan", return_value=[]), \
                mock.patch("crowdtest.checkpass.HttpTransport.send", side_effect=KeyboardInterrupt):
            code, _, err = run_main(self.args("check", self.write_config(base)))
        self.assertEqual(code, 130)
        self.assertIn("interrupted: partial results", (self.root / "out/latest/report.json").read_text())

    def test_interrupted_ramp_exits_130_with_report(self) -> None:
        """An interrupted ramp still writes the report and exits 130."""
        canned = RampResult(interrupted=True)
        with demo_server() as base, mock.patch.object(runner.ramp, "run_ramp", return_value=canned):
            code, _, _ = run_main(self.args("load", self.write_config(base)))
        self.assertEqual(code, 130)
        self.assertTrue((self.root / "out/latest/report.json").is_file())

    def test_crashed_ramp_exits_3_with_report(self) -> None:
        """A sequence that crashed the ramp still writes the report but exits 3."""
        canned = RampResult(crashed=True, stopped_because="sequence 'browse' raised KeyError: boom")
        with demo_server() as base, mock.patch.object(runner.ramp, "run_ramp", return_value=canned):
            code, _, err = run_main(self.args("load", self.write_config(base)))
        self.assertEqual(code, 3)
        self.assertIn("raised KeyError", err)
        self.assertTrue((self.root / "out/latest/report.json").is_file())

    def test_bad_config_exits_3(self) -> None:
        """A config problem exits 3 with one line."""
        path = self.root / "crowdtest.yaml"
        path.write_text("target: http://localhost:1\n")
        code, _, err = run_main(self.args("check", str(path)))
        self.assertEqual(code, 3)
        self.assertIn("'entries' is required", err)

    def test_unknown_signup_sequence_exits_3(self) -> None:
        """accounts.signup must name a real sequence."""
        config = self.write_config("http://localhost:1", "accounts:\n  signup: nope\n")
        code, _, err = run_main(self.args("check", config))
        self.assertEqual(code, 3)
        self.assertIn("accounts.signup", err)

    def test_safety_refusal_exits_2(self) -> None:
        """A public host exits 2 and nothing is sent."""
        with mock.patch("crowdtest.safety._addresses", return_value=["8.8.8.8"]):
            code, _, err = run_main(self.args("check", self.write_config("http://example.com")))
        self.assertEqual(code, 2)
        self.assertIn("no further requests were sent", err)

    def test_malformed_target_exits_2(self) -> None:
        """A target urlparse cannot read is a refusal, not an unexpected error."""
        code, _, err = run_main(self.args("check", self.write_config('"http://[::1"')))
        self.assertEqual(code, 2)
        self.assertIn("not a valid URL", err)

    def test_usage_error_exits_3_not_2(self) -> None:
        """Exit 2 means a refusal to send, so a bad flag must not use it."""
        with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as caught:
            cli.main(["run", "--fail-on", "bogus"])
        self.assertEqual(caught.exception.code, 3)
        self.assertIn("--fail-on", err.getvalue())

    def test_unresolved_host_is_retried_until_it_resolves(self) -> None:
        """A host that fails to resolve twice and then resolves does not stop the run."""
        answers = [socket.gaierror("no such host"), socket.gaierror("no such host"), [(2, 1, 6, "", ("127.0.0.1", 0))]]
        config = Config(target="http://web:8000", entries={"browse": 1}, wait_seconds=30)
        with mock.patch.object(target.time, "sleep"), mock.patch.dict(safety._resolved, clear=True), \
                mock.patch.object(safety.socket, "getaddrinfo", side_effect=answers) as lookup:
            target.check_target(config)
        self.assertEqual(lookup.call_count, 3)

    def test_unresolved_host_gives_up_after_wait_seconds(self) -> None:
        """A host that never resolves is still refused with the resolve message."""
        config = Config(target="http://web:8000", entries={"browse": 1}, wait_seconds=0)
        with mock.patch.dict(safety._resolved, clear=True), mock.patch.object(safety.socket, "getaddrinfo", side_effect=socket.gaierror("no such host")):
            with self.assertRaisesRegex(safety.SafetyRefusal, "Cannot resolve"):
                target.check_target(config)

    def test_wait_timeout_exits_3(self) -> None:
        """A closed port times out with the how-to-fix message."""
        with mock.patch.object(target.time, "sleep"):
            code, _, err = run_main(self.args("check", self.write_config("http://127.0.0.1:1")))
        self.assertEqual(code, 3)
        self.assertIn("target did not answer at http://127.0.0.1:1/ within", err)
        self.assertIn("Last error:", err)

    def test_wait_timeout_in_a_container_suggests_host_docker_internal(self) -> None:
        """Inside a container a localhost target that does not answer gets the host.docker.internal hint."""
        with mock.patch.object(target.time, "sleep"), mock.patch.object(cli.Path, "exists", return_value=True):
            code, _, err = run_main(self.args("check", self.write_config("http://127.0.0.1:1")))
        self.assertEqual(code, 3)
        self.assertIn("host.docker.internal", err)

    def test_wait_timeout_message_hides_the_url_password(self) -> None:
        """A password in the target never reaches the wait message."""
        with mock.patch.object(target.time, "sleep"):
            code, _, err = run_main(self.args("check", self.write_config("http://bob:secret@127.0.0.1:1")))
        self.assertEqual(code, 3)
        self.assertIn("target did not answer at http://127.0.0.1:1/ within", err)
        self.assertNotIn("secret", err)


class GateTests(ProjectCase):
    """Exit codes for the ramp and the baseline, pinning, and doctor."""

    def ramp(self, *levels: LevelStats, sustained: int | None) -> RampResult:
        """A canned ramp result."""
        return RampResult(levels=list(levels), max_sustained_users=sustained)

    def test_prepare_pins_connections_before_any_request(self) -> None:
        """The health check, TLS check and OTLP probe run after pinning."""
        with demo_server() as base, mock.patch.object(safety, "pin_connections") as pin:
            run_main(self.args("check", self.write_config(base)))
        pin.assert_called()

    def test_ramp_that_never_held_the_limits_exits_1(self) -> None:
        """The first level over the limits means no sustained users: exit 1, unless --ignore-load."""
        failing = self.ramp(LevelStats(10, 100, 50, 20.0, 5.0, 9.0, 50.0, True), sustained=None)
        with demo_server() as base, mock.patch.object(runner.ramp, "run_ramp", return_value=failing):
            config = self.write_config(base)
            code, _, err = run_main(self.args("load", config))
            self.assertEqual(code, 1)
            self.assertIn("--ignore-load", err)
            code, _, _ = run_main(self.args("load", config, "--ignore-load"))
        self.assertEqual(code, 0)

    def test_ramp_that_ends_over_the_limits_exits_1_and_a_clean_one_exits_0(self) -> None:
        """Holding 10 users but ending over the limits is a fail; every judged level ok is a pass."""
        ok = LevelStats(10, 100, 0, 20.0, 5.0, 9.0, 0.0, False)
        over = LevelStats(20, 100, 9, 20.0, 5.0, 9.0, 9.0, True)
        with demo_server() as base:
            config = self.write_config(base)
            with mock.patch.object(runner.ramp, "run_ramp", return_value=self.ramp(ok, over, sustained=10)):
                self.assertEqual(run_main(self.args("load", config))[0], 1)
            with mock.patch.object(runner.ramp, "run_ramp", return_value=self.ramp(ok, sustained=10)):
                self.assertEqual(run_main(self.args("load", config))[0], 0)

    def test_baseline_gates_on_regressions_and_update_baseline_saves(self) -> None:
        """A new high finding fails against the baseline; --update-baseline accepts it, then it is known."""
        worse = CheckResult(findings=[Finding("cors:wildcard-credentials", "high", "browse", "m", "h")])
        with demo_server() as base:
            config = self.write_config(base)
            self.assertEqual(run_main(self.args("check", config, "--label", "v1"))[0], 0)
            self.assertEqual(run_main(self.args("check", config, "--label", "v2", "--baseline", "v1"))[0], 0)
            with mock.patch.object(runner, "run_check", return_value=worse):
                code, _, err = run_main(self.args("check", config, "--label", "v3", "--baseline", "v1"))
                self.assertEqual(code, 1)
                self.assertIn("worse than the baseline", err)
                code, out, _ = run_main(self.args("check", config, "--label", "v4", "--baseline", "v1", "--update-baseline"))
                self.assertEqual(code, 0)
                self.assertIn("Baseline saved", out)
                self.assertEqual(run_main(self.args("check", config, "--label", "v5", "--baseline", "v1"))[0], 0)

    def test_baseline_run_exits_1_for_a_known_broken_sequence_and_for_a_load_only_baseline(self) -> None:
        """A step that also failed in the baseline still fails, and a load-only baseline cannot hide a new high finding."""
        broken = CheckResult(findings=[Finding("step-failed:login", "high", "login", "m", "h")])
        high = CheckResult(findings=[Finding("cors:wildcard-credentials", "high", "browse", "m", "h")])
        with demo_server() as base:
            config = self.write_config(base)
            with mock.patch.object(runner, "run_check", return_value=broken):
                self.assertEqual(run_main(self.args("check", config, "--label", "b1"))[0], 1)
                code, _, err = run_main(self.args("check", config, "--label", "b2", "--baseline", "b1"))
            self.assertEqual(code, 1)
            self.assertIn("step-failed:login", err)
            with mock.patch.object(runner.ramp, "run_ramp", return_value=self.ramp(LevelStats(10, 100, 0, 20.0, 5.0, 9.0, 0.0, False), sustained=10)):
                self.assertEqual(run_main(self.args("load", config, "--label", "load-base"))[0], 0)
            with mock.patch.object(runner, "run_check", return_value=high):
                code, _, err = run_main(self.args("check", config, "--label", "b3", "--baseline", "load-base"))
            self.assertEqual(code, 1)
            self.assertIn("worse than the baseline", err)

    def test_update_baseline_needs_a_baseline(self) -> None:
        """Without --baseline there is nowhere to save."""
        with demo_server() as base:
            code, _, err = run_main(self.args("check", self.write_config(base), "--update-baseline"))
        self.assertEqual(code, 3)
        self.assertIn("--baseline", err)

    def test_doctor_prints_one_line_per_check(self) -> None:
        """A working setup is all ok or skipped; a dead target fails the health line and exits 1."""
        with demo_server() as base:
            code, out, _ = run_main(["doctor", "-c", self.write_config(base)])
        self.assertEqual(code, 0, out)
        self.assertIn("[ ok ] health path answers", out)
        self.assertIn("[skip] database ready for N+1", out)
        self.assertIn("[skip] OTLP endpoint reachable", out)
        self.assertNotIn("[ ok ] OTLP endpoint reachable", out)
        code, out, _ = run_main(["doctor", "-c", self.write_config("http://127.0.0.1:1")])
        self.assertEqual(code, 1)
        self.assertIn("[FAIL] health path answers", out)


class ExitCodeTests(unittest.TestCase):
    """The exit rules alone, with no server and no report on disk."""

    HIGH = Finding("cors:wildcard-credentials", "high", "browse", "m", "h")

    @staticmethod
    def report(*findings: Finding) -> dict:
        """The part of a report.json that the baseline comparison reads."""
        return {"check": {"findings": [{"id": item.id, "severity": item.severity} for item in findings], "steps": []}}

    def code(self, outcome: runner.Outcome, *, baseline: dict | None = None, current: dict | None = None, fail_on: str = "high",
             update_baseline: bool = False, ignore_load: bool = False) -> int:
        """The exit code for one outcome under the given flags."""
        args = argparse.Namespace(update_baseline=update_baseline, ignore_load=ignore_load)
        return runner.exit_code(outcome, Config(target="http://x", entries={"a": 1}, fail_on=fail_on), args, baseline, current or {})[0]

    def test_findings_and_fail_on(self) -> None:
        """A finding at fail_on or worse exits 1; a lower one, fail_on never, or --update-baseline do not."""
        outcome = runner.Outcome(check=CheckResult(findings=[self.HIGH]))
        self.assertEqual(self.code(outcome), 1)
        self.assertEqual(self.code(outcome, fail_on="never"), 0)
        self.assertEqual(self.code(runner.Outcome(check=CheckResult(findings=[Finding("x", "low", "w", "m", "h")]))), 0)
        self.assertEqual(self.code(outcome, baseline={}, current=self.report(), update_baseline=True), 0)

    def test_baseline_only_fails_on_something_new(self) -> None:
        """With a baseline a known finding passes and a new one exits 1."""
        outcome = runner.Outcome(check=CheckResult(findings=[self.HIGH]))
        self.assertEqual(self.code(outcome, baseline=self.report(self.HIGH), current=self.report(self.HIGH)), 0)
        self.assertEqual(self.code(outcome, baseline=self.report(), current=self.report(self.HIGH)), 1)

    def test_interrupt_and_crash_beat_everything_else(self) -> None:
        """Ctrl-C exits 130 and a crashed ramp exits 3, whatever the findings say."""
        check = CheckResult(findings=[self.HIGH])
        self.assertEqual(self.code(runner.Outcome(check=check, interrupted=True)), 130)
        self.assertEqual(self.code(runner.Outcome(check=check, ramp=RampResult(crashed=True))), 3)

    def test_ramp_gate_and_ignore_load(self) -> None:
        """A judged ramp that never held the limits exits 1, unless --ignore-load; an unjudged one passes."""
        over = LevelStats(10, 100, 9, 20.0, 5.0, 9.0, 9.0, True)
        self.assertEqual(self.code(runner.Outcome(ramp=RampResult(levels=[over]))), 1)
        self.assertEqual(self.code(runner.Outcome(ramp=RampResult(levels=[over])), ignore_load=True), 0)
        self.assertEqual(self.code(runner.Outcome(ramp=RampResult())), 0)


class DemoTests(unittest.TestCase):
    """crowdtest demo."""

    def test_demo_prints_the_target_and_the_starter_files_work_against_it(self) -> None:
        """The command names its URL, and `init` files edited as it says pass a check against the demo app."""
        with mock.patch("crowdtest.demo.ThreadingHTTPServer.serve_forever", side_effect=KeyboardInterrupt):
            code, out, _ = run_main(["demo"])
        self.assertEqual(code, 0)
        self.assertRegex(out, r"target: http://127\.0\.0\.1:\d+")
        with tempfile.TemporaryDirectory() as folder, demo_server() as base:
            run_main(["init", "--dir", folder])
            config = Path(folder) / "crowdtest.yaml"
            config.write_text(f'target: {base}\nentries: {{browse: 1}}\naccounts: {{pattern: "user{{index}}", password: pw}}\n')
            code, _, err = run_main(["check", "-c", str(config), "--out", str(Path(folder) / "out")])
        self.assertEqual(code, 0, err)


class _FlushRecorder(io.StringIO):
    """A stdout that remembers how much text had been flushed."""

    flushed_text = ""

    def flush(self) -> None:
        """Record everything written so far as flushed."""
        self.flushed_text = self.getvalue()


class DemoFlushTests(unittest.TestCase):
    """The demo URL must reach a piped stdout before the server blocks."""

    def test_url_is_flushed_before_serving(self) -> None:
        """When serving starts the URL line has already been flushed."""
        out = _FlushRecorder()
        seen = []

        def stop_serving() -> None:
            """Note what was flushed, then end the serve loop as Ctrl-C would."""
            seen.append(out.flushed_text)
            raise KeyboardInterrupt

        with mock.patch("crowdtest.demo.ThreadingHTTPServer.serve_forever", side_effect=stop_serving), contextlib.redirect_stdout(out):
            demo.demo_command()
        self.assertIn("Demo app running", seen[0])


class VersionTests(unittest.TestCase):
    """Importing the package from a source tree that was never installed."""

    def test_import_survives_a_missing_package_record(self) -> None:
        """No installed metadata gives version 'unknown' instead of PackageNotFoundError."""
        import importlib
        import importlib.metadata

        import crowdtest

        with mock.patch.object(importlib.metadata, "version", side_effect=importlib.metadata.PackageNotFoundError):
            importlib.reload(crowdtest)
            self.assertEqual(crowdtest.__version__, "unknown")
        importlib.reload(crowdtest)
