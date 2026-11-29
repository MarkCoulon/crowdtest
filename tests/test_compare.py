"""Tests for comparing a run with a baseline."""

import json
import tempfile
import unittest
from pathlib import Path

from crowdtest.compare import compare, load_baseline, regressions


def make_report(label: str, users: int | None, steps: dict, *, cpus: int = 4, findings=(), queries=None, stop="limit") -> dict:
    """A hand-built report with ramp steps {name: p95} and optional check data."""

    def timing(name: str, p95: float) -> dict:
        """A ramp timing row."""
        return {"name": name, "count": 5, "failures": 0, "p50_ms": p95 / 2, "p95_ms": p95}

    return {
        "schema_version": 1, "label": label, "target": "http://x", "host": {"cpus": cpus, "platform": "linux"},
        "check": {"steps": [{"name": name, "status": 200, "ms": 1, "queries": count} for name, count in (queries or {}).items()],
                  "sequences": [], "findings": [{"id": finding_id, "severity": "low", "where": "step", "message": "msg", "hint": ""} for finding_id in findings],
                  "notes": []},
        "ramp": {"max_sustained_users": users, "stopped_because": stop,
                 "steps": [timing(name, p95) for name, p95 in steps.items()], "sequences": [timing("login", 100)]},
    }


class CompareTests(unittest.TestCase):
    """Comparison of two reports."""

    def test_capacity_change(self) -> None:
        """Capacity change is a percentage of the baseline."""
        result = compare(make_report("a", 100, {}), make_report("b", 80, {}))
        self.assertEqual(result["capacity"], {"baseline": 100, "current": 80, "change_percent": -20.0})

    def test_step_slowdown_ordering_and_missing_baseline(self) -> None:
        """Worst slowdown first; a zero baseline gives no percentage and sorts last."""
        result = compare(make_report("a", 1, {"x": 100, "y": 100, "z": 0}), make_report("b", 1, {"x": 110, "y": 300, "z": 5}))
        self.assertEqual([row["name"] for row in result["steps"]], ["y", "x", "z"])
        self.assertEqual(result["steps"][0]["change_percent"], 200.0)
        self.assertIsNone(result["steps"][2]["change_percent"])
        self.assertEqual(result["sequences"][0]["name"], "login")

    def test_step_only_on_one_side(self) -> None:
        """Names on one side only are listed, not compared."""
        result = compare(make_report("a", 1, {"old": 10}), make_report("b", 1, {"new": 10}))
        self.assertEqual((result["only_in_baseline"], result["only_in_current"]), (["old"], ["new"]))
        self.assertEqual(result["steps"], [])

    def test_queries_only_where_they_differ(self) -> None:
        """Equal query counts are left out."""
        result = compare(make_report("a", 1, {}, queries={"p": 3, "q": 4}), make_report("b", 1, {}, queries={"p": 3, "q": 40}))
        self.assertEqual(result["queries"], [{"name": "q", "baseline": 4, "current": 40}])

    def test_new_and_resolved_findings(self) -> None:
        """Findings are compared by id."""
        result = compare(make_report("a", 1, {}, findings=["one", "two"]), make_report("b", 1, {}, findings=["two", "three"]))
        self.assertEqual(result["findings"], {"new": ["three"], "resolved": ["one"]})

    def test_warnings(self) -> None:
        """Different hardware, a missing check and an interrupted ramp each warn."""
        current = make_report("b", 1, {}, cpus=8, stop="interrupted")
        current["check"] = None
        text = " ".join(compare(make_report("a", 1, {}), current)["warnings"])
        self.assertIn("same machine", text)
        self.assertIn("Not compared: current run 'b' has no check (it was load only)", text)
        self.assertIn("interrupted", text)
        self.assertEqual(compare(make_report("a", 1, {}), make_report("b", 1, {}))["warnings"], [])

    def test_same_shape_on_both_sides_is_not_a_warning(self) -> None:
        """Two check-only runs (or two load-only runs) compare quietly: nothing is missing on one side only."""
        for dropped in ("ramp", "check"):
            base, current = make_report("a", 1, {}), make_report("b", 1, {})
            base[dropped] = current[dropped] = None
            self.assertEqual(compare(base, current)["warnings"], [], dropped)


class MissingSectionTests(unittest.TestCase):
    """A missing section is not an empty one."""

    def test_no_ramp_on_one_side(self) -> None:
        """Capacity is None, one warning names the gap, and check-pass rows are compared."""
        base = make_report("v1", 10, {"x": 10}, findings=["f"])
        base["check"]["sequences"] = [{"name": "login", "ms": 10.0, "ok": True}, {"name": "login", "ms": 30.0, "ok": True}]
        base["check"]["steps"] = [{"name": "s", "status": 200, "ms": 100.0, "queries": None}]
        current = make_report("v2", None, {}, findings=["f"])
        current["ramp"] = None
        current["check"]["sequences"] = [{"name": "login", "ms": 40.0, "ok": True}, {"name": "only-now", "ms": 1.0, "ok": True}]
        current["check"]["steps"] = [{"name": "s", "status": 200, "ms": 150.0, "queries": None}]
        result = compare(base, current)
        self.assertIsNone(result["capacity"])
        self.assertEqual(result["source"], "check pass")
        self.assertIn("Not compared: current run 'v2' has no load run (it was check only)", result["warnings"])
        login = result["sequences"][0]
        self.assertEqual((login["name"], login["p95_baseline"], login["p95_current"], login["change_percent"]), ("login", 20.0, 40.0, 100.0))
        self.assertEqual(result["steps"][0]["p95_current"], 150.0)
        self.assertEqual(result["only_in_current"], ["only-now"])
        self.assertEqual(result["findings"], {"new": [], "resolved": []})

    def test_no_check_on_one_side(self) -> None:
        """Findings and queries are None, and names only count when both sides have the section."""
        base = make_report("v1", 10, {"x": 10})
        base["check"] = None
        result = compare(base, make_report("v2", 10, {"x": 10, "extra": 5}))
        self.assertIsNone(result["findings"])
        self.assertEqual(result["queries"], [])
        self.assertEqual(result["source"], "ramp")
        self.assertIn("Not compared: baseline 'v1' has no check (it was load only)", result["warnings"])

    def test_small_changes_are_same(self) -> None:
        """Rows carry the numbers; the label rule is in the report, so a 5 to 7 ms step still has +40%."""
        row = compare(make_report("a", 1, {"x": 5}), make_report("b", 1, {"x": 7}))["steps"][0]
        self.assertEqual(row["change_percent"], 40.0)


class LoadBaselineTests(unittest.TestCase):
    """Reading a baseline file."""

    def write(self, text: str) -> Path:
        """Write text to a temp file and return its path."""
        directory = Path(tempfile.mkdtemp())
        path = directory / "report.json"
        path.write_text(text)
        return path

    def test_good_file(self) -> None:
        """A valid report loads."""
        self.assertEqual(load_baseline(self.write(json.dumps(make_report("a", 1, {}))))["label"], "a")

    def test_errors(self) -> None:
        """Missing, malformed, foreign and newer files raise ValueError."""
        newer = make_report("a", 1, {})
        newer["schema_version"] = 99
        text_version = make_report("a", 1, {})
        text_version["schema_version"] = "1"
        for path in (Path("/nonexistent/report.json"), self.write("{nope"), self.write('{"a": 1}'), self.write(json.dumps(newer)),
                     self.write(json.dumps(text_version))):
            with self.assertRaises(ValueError):
                load_baseline(path)



class RegressionTests(unittest.TestCase):
    """What a baseline gates on."""

    def with_severity(self, report: dict, severity: str) -> dict:
        """The report with every finding set to severity."""
        for item in report["check"]["findings"]:
            item["severity"] = severity
        return report

    def test_new_high_or_medium_finding_is_a_regression_low_is_not(self) -> None:
        """Only a new finding at medium or high counts, and a known one does not."""
        base = make_report("a", 1, {}, findings=["known"])
        self.assertEqual(regressions(base, self.with_severity(make_report("b", 1, {}, findings=["known", "fresh"]), "high")),
                         ["new high finding fresh"])
        self.assertEqual(regressions(base, self.with_severity(make_report("b", 1, {}, findings=["known"]), "high")), [])
        self.assertEqual(regressions(base, make_report("b", 1, {}, findings=["known", "fresh"])), [])

    def test_failed_step_regresses_even_when_the_baseline_had_it(self) -> None:
        """A step-failed finding fails the run whether or not the baseline already carried it."""
        base = self.with_severity(make_report("a", 1, {}, findings=["step-failed:login"]), "high")
        now = self.with_severity(make_report("b", 1, {}, findings=["step-failed:login"]), "high")
        self.assertEqual(len(regressions(base, now)), 1)
        self.assertEqual(regressions(base, now, "never"), [])

    def test_fail_on_sets_the_lowest_severity_that_regresses(self) -> None:
        """A new medium finding regresses under fail_on medium but not under the default high."""
        base = make_report("a", 1, {})
        now = self.with_severity(make_report("b", 1, {}, findings=["fresh"]), "medium")
        self.assertEqual(regressions(base, now), [])
        self.assertEqual(regressions(base, now, "medium"), ["new medium finding fresh"])

    def test_load_only_baseline_treats_every_current_finding_as_new(self) -> None:
        """A baseline with no check section cannot excuse a high finding."""
        load_only = make_report("a", 1, {})
        load_only["check"] = None
        now = self.with_severity(make_report("b", 1, {}, findings=["fresh"]), "high")
        self.assertEqual(regressions(load_only, now), ["new high finding fresh"])

    def test_queries_regress_only_by_three_and_over_tolerance(self) -> None:
        """Three more queries and more than 10 percent is a regression; two more, or three on a big count, is not."""
        base = make_report("a", 1, {}, queries={"small": 2, "tiny": 2, "big": 100})
        now = make_report("b", 1, {}, queries={"small": 5, "tiny": 4, "big": 103})
        self.assertEqual(regressions(base, now), ["small runs 3 more queries (2 to 5)"])

    def test_nothing_to_compare_without_both_check_passes(self) -> None:
        """A load-only current run, or no query data on either side, gives no regressions."""
        load_only = make_report("a", 1, {})
        load_only["check"] = None
        self.assertEqual(regressions(make_report("b", 1, {}, findings=["x"]), load_only), [])
        self.assertEqual(regressions(load_only, make_report("b", 1, {}, findings=["x"])), [])
