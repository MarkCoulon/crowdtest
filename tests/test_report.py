"""Tests for building, rendering and writing the report."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from crowdtest.compare import compare
from crowdtest.config import AccountsConfig, Config
from crowdtest.report import build, render_markdown, write
from crowdtest.results import CheckResult, Finding, LevelStats, RampResult, StepRecord, TimingStats
from tests.test_compare import make_report


def sample_check() -> CheckResult:
    """A check result with an N+1 step, a finding and a note."""
    return CheckResult(
        steps=[StepRecord("home", 200, 5, 3), StepRecord("list", 200, 9, 120)],
        findings=[Finding("n-plus-one:list", "medium", "list", "ran 100 times", "Use a join."),
                  Finding("header:home", "low", "home", "no CSP", "Add a CSP.")],
        notes=["check note"])


def sample_ramp() -> RampResult:
    """A ramp result with two levels and a named sequence."""
    return RampResult(
        levels=[LevelStats(5, 100, 0, 12.5, 40, 90, 0.0, False), LevelStats(10, 200, 8, 20.0, 400, 1500, 4.0, True)],
        max_sustained_users=5, stopped_because="p95 over limit", p95_limit_ms=1000, fail_limit_percent=1.0, level_seconds=30,
        steps=[TimingStats("home", 50, 0, 20, 80), TimingStats("list", 50, 4, 300, 1500)],
        sequences=[TimingStats("login", 10, 0, 50, 70)], turns=20, failed_turns=2, notes=["ramp note"])


def sample_report(check=True, ramp=True) -> dict:
    """A built report with a secret in the config."""
    config = Config(target="http://t", entries={"browse": 1}, accounts=AccountsConfig(pattern="u{n}", password="hunter2"))
    return build(config, sample_check() if check else None, sample_ramp() if ramp else None, label="v1")


class ReportTests(unittest.TestCase):
    """Build, render and write."""

    def test_build_shape_and_redaction(self) -> None:
        """Build has the agreed keys and hides the password."""
        report = sample_report()
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual((report["label"], report["target"]), ("v1", "http://t"))
        self.assertEqual(set(report["host"]), {"cpus", "platform", "python"})
        self.assertNotIn("hunter2", json.dumps(report))
        self.assertTrue(report["created"].endswith("+00:00"))
        self.assertIsNone(sample_report(check=False)["check"])

    def test_render_full(self) -> None:
        """Headings, numbers, N+1 mark, sequences and grafana line appear in order."""
        text = render_markdown(sample_report(), grafana="http://g")
        order = ["# crowdtest report: v1", "## Verdict", "## Security smoke check", "## Database queries", "## Load", "## Timings", "## Notes"]
        positions = [text.index(heading) for heading in order]
        self.assertEqual(positions, sorted(positions))
        self.assertIn("| list | 120 | N+1 |", text)
        self.assertIn("| 10 | 200 | 20.0 | 400 | 1500 | 4.0 | over limit |", text)
        self.assertIn("Failed turns / turns: 2 / 20", text)
        self.assertIn("| login |", text)
        self.assertIn("- n-plus-one: Use a join.", text)
        self.assertIn("service `crowdtest` and label `v1`", text)
        self.assertIn("Spans named crowdtest are measured from the outside. Spans from your app appear in the same trace "
                      "only if your app is instrumented with OpenTelemetry.", text)
        self.assertNotIn("—", text)

    def test_render_single_part(self) -> None:
        """A report with only one part skips the other cleanly."""
        check_only = render_markdown(sample_report(ramp=False))
        self.assertIn("## Database queries", check_only)
        self.assertNotIn("## Load", check_only)
        ramp_only = render_markdown(sample_report(check=False))
        self.assertIn("## Load", ramp_only)
        self.assertNotIn("## Security", ramp_only)

    def test_no_findings_and_skipped_queries(self) -> None:
        """Empty findings say so; uncounted queries drop the section but keep the note."""
        report = sample_report()
        report["check"]["findings"] = []
        for step in report["check"]["steps"]:
            step["queries"] = None
        text = render_markdown(report)
        self.assertIn("No findings.", text)
        self.assertNotIn("## Database queries", text)
        self.assertIn("N+1 check skipped", render_markdown({**report, "check": {**report["check"], "notes": ["N+1 check skipped: no database"]}}))

    def test_render_with_comparison(self) -> None:
        """The comparison section shows capacity, verdicts and warnings."""
        report = sample_report()
        base = make_report("v0", 10, {"home": 40, "list": 1000}, cpus=1)
        text = render_markdown(report, compare(base, report))
        self.assertIn("## Comparison with baseline", text)
        self.assertIn("10 -> 5 users (-50%)", text)
        self.assertIn("| home | 40 | 80 | +100% | slower |", text)
        self.assertIn("| list | 1000 | 1500 | +50% | slower |", text)
        self.assertIn("Against v0", text)
        self.assertIn("same machine", text)

    def test_cells_are_escaped_and_label_flattened(self) -> None:
        """Pipes and newlines in cells and the label cannot break the table or the heading."""
        report = sample_report()
        report["label"] = "v1\nrc|2"
        report["check"]["findings"] = [{"id": "x:y", "severity": "high", "where": "a|b", "message": "line1\nline2 | pipe", "hint": ""}]
        text = render_markdown(report)
        self.assertIn("# crowdtest report: v1 rc|2", text)
        self.assertIn("| high | x | a\\|b | line1 line2 \\| pipe |", text)

    def test_each_missing_header_gets_its_own_row(self) -> None:
        """Low missing-header findings are not merged into one row that hides the other headers."""
        report = sample_report()
        report["check"]["findings"] = [{"id": f"missing-header:{name}", "severity": "low", "where": "home: GET /",
                                        "message": f"no {name} header", "hint": "add it"} for name in ("referrer-policy", "x-frame-options")]
        text = render_markdown(report)
        self.assertIn("no referrer-policy header", text)
        self.assertIn("no x-frame-options header", text)

    def test_verdict_says_when_n_plus_one_was_skipped(self) -> None:
        """A skipped N+1 check is stated in the verdict, not only in the notes."""
        report = sample_report()
        report["check"]["notes"] = ["N+1 check skipped: no `database:` set in crowdtest.yaml"]
        verdict = render_markdown(report)
        self.assertIn("N+1 check: skipped", verdict[verdict.index("## Verdict"):verdict.index("## Security")])

    def test_report_json_has_no_absolute_sequences_path(self) -> None:
        """Only the file name of the sequences file is kept, so a shared report does not carry a home directory."""
        config = Config(target="http://t", entries={"a": 1}, sequences="/home/someone/proj/sequences.py")
        self.assertEqual(config.redacted()["sequences"], "sequences.py")

    def test_verdict_block_leads(self) -> None:
        """The verdict block comes first, counts high and medium findings and names the worst two."""
        text = render_markdown(sample_report())
        verdict = text[text.index("## Verdict"):text.index("## Security")]
        self.assertIn("High and medium findings: 1 (worst: n-plus-one:list)", verdict)
        self.assertIn("Max sustained users: 5. Ramp stopped because: p95 over limit", verdict)
        self.assertIn("Steps with N+1: 1", verdict)
        self.assertIn("the full list is in report.json", verdict)
        self.assertNotIn("Against", verdict)
        self.assertNotIn("Host:", text)

    def test_failed_steps_have_their_own_section_before_security(self) -> None:
        """A step-failed finding is shown under Steps that failed and in the verdict, not in the security table."""
        report = sample_report()
        report["check"]["findings"].append({"id": "step-failed:login: POST /login/", "severity": "medium",
                                            "where": "login: POST /login/", "message": "Sequence 'login' stopped",
                                            "hint": "Fix the sequence."})
        text = render_markdown(report)
        verdict = text[text.index("## Verdict"):text.index("## Steps that failed")]
        self.assertIn("- Steps that failed: 1 (login: POST /login/).", verdict)
        self.assertLess(text.index("## Steps that failed"), text.index("## Security smoke check"))
        security = text[text.index("## Security smoke check"):text.index("## Database queries")]
        self.assertNotIn("step-failed", security)
        self.assertNotIn("login: POST", security)
        self.assertIn("High and medium findings: 1 (worst: n-plus-one:list)", text)
        self.assertNotIn("## Steps that failed", render_markdown(sample_report()))

    def test_security_groups_by_kind(self) -> None:
        """Findings share a row per severity and kind; many low rows collapse to one line."""
        report = sample_report()
        report["check"]["findings"] = [
            {"id": f"n-plus-one:h{index}", "severity": "medium", "where": f"step{index}", "message": "m", "hint": "fix it"}
            for index in range(5)
        ] + [
            {"id": f"low-kind{index}:x", "severity": "low", "where": "w", "message": "m", "hint": ""} for index in range(16)
        ] + [{"id": "cookie:session:samesite", "severity": "medium", "where": "w", "message": "c", "hint": ""}]
        text = render_markdown(report)
        self.assertIn("| medium | n-plus-one | step0, step1, step2 and 2 more | m |", text)
        self.assertIn("| medium | cookie:session | w | c |", text)
        self.assertIn("16 low findings (full list in report.json).", text)
        self.assertNotIn("low-kind0", text)

    def test_comparison_only_with_content(self) -> None:
        """No section when nothing but a capacity change; none shown for a missing side; one headline."""
        report = sample_report(check=False)
        base = make_report("v0", 10, {})
        base["ramp"]["sequences"] = []
        report["ramp"]["steps"], report["ramp"]["sequences"] = [], []
        text = render_markdown(report, compare(base, report))
        self.assertNotIn("## Comparison with baseline", text)
        self.assertEqual(text.count("10 -> 5 users"), 1)
        gap_base = make_report("v0", None, {})
        gap_base["check"] = None
        text = render_markdown(sample_report(ramp=False), compare(gap_base, sample_report(ramp=False)))
        self.assertNotIn("None", text)
        self.assertNotIn("capacity", text)
        self.assertNotIn("Resolved findings", text)

    def test_missing_side_prints_warning_and_check_pass_title(self) -> None:
        """A check-only run against a load baseline warns and titles the table as check pass."""
        base = make_report("v0", 10, {"home": 40})
        base["check"]["sequences"] = [{"name": "login", "ms": 100.0, "ok": True}]
        report = sample_report(ramp=False)
        report["check"]["sequences"] = [{"name": "login", "ms": 300.0, "ok": True}]
        text = render_markdown(report, compare(base, report))
        self.assertIn("(check pass ms)", text)
        self.assertIn("| login | 100 | 300 | +200% | slower |", text)
        self.assertIn("Not compared: current run 'v1' has no load run (it was check only)", text)

    def test_small_absolute_change_is_same(self) -> None:
        """A 5 ms to 7 ms step is same; a large percent and large ms change is slower."""
        base = make_report("v0", 5, {"tiny": 5, "big": 100})
        report = sample_report()
        report["ramp"]["steps"] = [{"name": "tiny", "count": 1, "failures": 0, "p50_ms": 7, "p95_ms": 7},
                                   {"name": "big", "count": 1, "failures": 0, "p50_ms": 200, "p95_ms": 200}]
        text = render_markdown(report, compare(base, report))
        self.assertIn("| tiny | 5 | 7 | +40% | same |", text)
        self.assertIn("| big | 100 | 200 | +100% | slower |", text)

    def test_urls_with_a_password_are_redacted_everywhere(self) -> None:
        """A password in the target or the OTLP endpoint reaches neither report.json nor report.md."""
        config = Config(target="http://bob:secret@localhost:8000/", entries={"a": 1}, otlp_endpoint="https://u:secret@otel:4318")
        report = build(config, None, None, label="v1")
        self.assertNotIn("secret", json.dumps(report) + render_markdown(report))

    def test_write_is_utf8_whatever_the_locale(self) -> None:
        """Step names with non-ASCII text are written as UTF-8 even where the default encoding is ASCII."""
        target = Path(tempfile.mkdtemp())
        code = ("import sys; from pathlib import Path; from crowdtest.report import write; "
                "write({'label': 'caf\\u00e9', 'created': '', 'target': 't', 'check': None, 'ramp': None}, Path(sys.argv[1]))")
        env = {**os.environ, "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0", "LC_ALL": "C"}
        done = subprocess.run([sys.executable, "-c", code, str(target)], env=env, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr[-300:])
        self.assertIn("caf\u00e9", (target / "report.md").read_text(encoding="utf-8"))

    def test_write(self) -> None:
        """Write creates the directory, report.json and report.md."""
        target = Path(tempfile.mkdtemp()) / "a" / "b"
        report = sample_report()
        self.assertEqual(write(report, target), target)
        self.assertEqual(json.loads((target / "report.json").read_text()), json.loads(json.dumps(report)))
        self.assertTrue((target / "report.md").read_text().startswith("# crowdtest report"))



class NPlusOneVerdictTests(unittest.TestCase):
    """The verdict does not read as clean when the N+1 check did not run."""

    def test_a_stopped_check_is_not_reported_as_zero_steps_with_n_plus_one(self) -> None:
        """A database connection that failed mid-run is stated as skipped, not as 'Steps with N+1: 0'."""
        report = sample_report()
        report["check"]["notes"] = ["N+1 check stopped: database connection failed (closed)"]
        verdict = render_markdown(report)
        self.assertIn("N+1 check: skipped", verdict)
        self.assertNotIn("Steps with N+1", verdict)
