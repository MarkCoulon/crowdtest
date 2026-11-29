"""docs/sample-report.md is what the real renderer prints for a fixed, made-up pair of runs, so it cannot go stale."""

import unittest
from pathlib import Path

from crowdtest.compare import compare
from crowdtest.config import Config
from crowdtest.report import build, render_markdown
from crowdtest.results import CheckResult, Finding, LevelStats, RampResult, SequenceTiming, StepRecord, TimingStats

SAMPLE = Path(__file__).resolve().parent.parent / "docs" / "sample-report.md"
INTRO = "> Sample output from `crowdtest run` with a baseline. The numbers are made up. Your numbers will differ.\n\n"


def fake_report(label: str, *, newer: bool) -> dict:
    """A built report from fixed results; newer=True is the later run, with a regression."""
    check = CheckResult(
        steps=[StepRecord("home: GET /", 200, 6, 3), StepRecord("read_blog: GET /blog/", 200, 40, 52 if newer else 4)],
        sequences=[SequenceTiming("home", 6, True), SequenceTiming("read_blog", 40, True)],
        findings=[
            Finding("missing-header:content-security-policy", "medium", "home: GET /", "The response has no content-security-policy header.",
                    "Set a Content-Security-Policy header so injected scripts cannot run."),
            Finding("version-leak:server", "low", "home: GET /", "The server header shows a software version.", "Remove the version from the server header."),
            *([Finding("n-plus-one:read_blog: GET /blog/", "medium", "read_blog: GET /blog/",
                       "One statement ran 48 times in this step: SELECT ... FROM blog_author WHERE id = $1", "Fetch the authors in one query (a join or prefetch).")]
              if newer else []),
            *([Finding("step-failed:write_blog: POST /write/", "high", "write_blog: POST /write/",
                       "Sequence 'write_blog' stopped at 'write_blog: POST /write/', which returned 403 instead of what the step expected.",
                       "Fix the sequence or the test account so it plays cleanly, then run again.")] if newer else []),
        ])
    users = 20 if newer else 30
    levels = [LevelStats(10, 410, 0, 13.7, 52, 180, 0.0, False), LevelStats(20, 760, 0, 25.3, 70, 410 if newer else 240, 0.0, False)]
    levels.append(LevelStats(30, 980, 14, 32.7, 160, 1240, 1.4, True) if newer else LevelStats(30, 1120, 0, 37.3, 75, 310, 0.0, False))
    ramp = RampResult(
        levels=levels, max_sustained_users=users, stopped_because="p95 over 1000 ms at 30 users" if newer else "reached the last level (30 users)",
        p95_limit_ms=1000, fail_limit_percent=1.0, level_seconds=30,
        steps=[TimingStats("read_blog: GET /blog/", 900, 0, 120, 640 if newer else 330), TimingStats("home: GET /", 400, 0, 5, 18)],
        sequences=[TimingStats("read_blog", 900, 0, 150, 700 if newer else 380), TimingStats("home", 400, 0, 6, 20)],
        turns=1300, failed_turns=14 if newer else 0)
    config = Config(target="http://localhost:8000", entries={"read_blog": 70, "home": 30})
    report = build(config, check, ramp, label=label)
    report["created"] = "2026-11-20T09:00:00+00:00"
    report["host"] = {"cpus": 8, "platform": "Linux", "python": "3.12.0"}
    return report


def render_sample() -> str:
    """The sample file's full text: the intro line, then the rendered report with a comparison."""
    baseline, current = fake_report("v1", newer=False), fake_report("v2", newer=True)
    return INTRO + render_markdown(current, compare(baseline, current))


class SampleReportTests(unittest.TestCase):
    """The checked-in sample matches the renderer."""

    def test_sample_report_matches_the_renderer(self) -> None:
        """If this fails, run `uv run python -m tests.test_sample_report` to rewrite docs/sample-report.md."""
        self.assertEqual(SAMPLE.read_text(encoding="utf-8"), render_sample())


if __name__ == "__main__":
    SAMPLE.write_text(render_sample(), encoding="utf-8")
