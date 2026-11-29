"""The check, load and run commands: play the phases, write the report and decide the exit code."""

import argparse
import contextlib
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path

from crowdtest import compare, logs, otel, ramp, report, safety
from crowdtest.checkpass import INTERRUPTED_NOTE, run_check_pass
from crowdtest.config import Config
from crowdtest.grafana import grafana_url
from crowdtest.nplus1 import NPlusOne
from crowdtest.prepare import prepare, resolve_baseline
from crowdtest.results import CheckResult, RampResult
from crowdtest.sequences import Registry
from crowdtest.target import RunError, wait_for_target


@dataclass
class Outcome:
    """What the phases of one command produced, and whether Ctrl-C or SIGTERM cut them short."""

    check: CheckResult | None = None
    ramp: RampResult | None = None
    interrupted: bool = False


@contextlib.contextmanager
def tracing_phase(config: Config, label: str, phase: str):
    """Start tracing for one phase (None when off) and always flush it on the way out."""
    tracing = otel.start(config, label=label, phase=phase)
    try:
        yield tracing
    finally:
        if tracing is not None:
            tracing.shutdown()


def run_check(config: Config, registry: Registry, label: str) -> CheckResult:
    """Run the check pass, with an N+1 reader when database is set."""
    reader, notes = NPlusOne.open(config.database)
    try:
        with tracing_phase(config, label, "check") as tracing:
            return run_check_pass(config, registry, nplus1=reader, notes=notes, tracing=tracing)
    finally:
        if reader is not None:
            reader.close()


def run_load(config: Config, registry: Registry, label: str, quick: bool) -> RampResult:
    """Run the ramp, printing one line per level."""
    def on_level(level) -> None:
        """Print one line for a finished level."""
        print(f"  {level.users} users: {level.rps:.1f} req/s, p95 {level.p95_ms:.0f} ms, {level.failure_percent:.1f}% failed")

    with tracing_phase(config, label, "ramp") as tracing:
        return ramp.run_ramp(config, registry, quick=quick, on_level=on_level, tracing=tracing)


def run_phases(args: argparse.Namespace, config: Config, registry: Registry) -> Outcome:
    """Run the check pass and the ramp the command asks for; a check pass cut short skips the ramp."""
    outcome = Outcome()
    if args.command in ("check", "run"):
        outcome.check = run_check(config, registry, args.label)
        outcome.interrupted = INTERRUPTED_NOTE in outcome.check.notes
    if args.command in ("load", "run") and not outcome.interrupted:
        outcome.ramp = run_load(config, registry, args.label, args.quick)
        outcome.interrupted = outcome.ramp.interrupted
    return outcome


def _ramp_failed(result: RampResult) -> bool:
    """True when the ramp judged some level and either none held the limits or the last judged level was over them."""
    judged = [level for level in result.levels if level.judged]
    return bool(judged) and (result.max_sustained_users is None or judged[-1].over_limit)


def _findings_failure(outcome: Outcome, config: Config, baseline: dict | None, current: dict) -> str:
    """Why the findings fail the run, or empty: worse than the baseline, or without one a finding at fail_on or worse."""
    if baseline:  # with a baseline, only getting worse fails the run; known findings do not
        worse = compare.regressions(baseline, current, config.fail_on)
        return f"Exiting 1: worse than the baseline: {'; '.join(worse)}." if worse else ""
    findings = outcome.check.findings if outcome.check else []
    if config.fail_on != "never" and any(compare.SEVERITY_RANK.get(finding.severity, 0) >= compare.SEVERITY_RANK[config.fail_on] for finding in findings):
        return f"Exiting 1: a finding or failed step is {config.fail_on} or worse (fail_on)."
    return ""


def exit_code(outcome: Outcome, config: Config, args: argparse.Namespace, baseline: dict | None, current: dict) -> tuple[int, str]:
    """The exit code and the line that says why (empty for 0). Needs no server, so the rules can be tested alone."""
    if outcome.interrupted:
        return 130, "Interrupted: the report holds partial results."
    if outcome.ramp and outcome.ramp.crashed:
        return 3, f"Exiting 3: a sequence crashed during the ramp: {outcome.ramp.stopped_because}"
    if not args.update_baseline and (why := _findings_failure(outcome, config, baseline, current)):  # saving a baseline never fails on findings
        return 1, why
    if outcome.ramp and not args.ignore_load and _ramp_failed(outcome.ramp):
        return 1, "Exiting 1: the ramp never held the limits or ended over them (--ignore-load to skip this)."
    return 0, ""


def print_summary(path: Path, outcome: Outcome) -> None:
    """Print where the report is, the finding counts, failed steps and the highest sustained users."""
    findings = outcome.check.findings if outcome.check else []
    failed_steps = sum(1 for finding in findings if finding.id.startswith("step-failed"))
    counts = {severity: sum(1 for finding in findings if finding.severity == severity and not finding.id.startswith("step-failed"))
              for severity in ("high", "medium", "low")}
    print(f"\nReport: {path}")
    if logs.log_path:
        print(f"Log: {logs.log_path}")
    print(f"Findings: {counts['high']} high, {counts['medium']} medium, {counts['low']} low" if outcome.check else "Findings: not checked (load only)")
    if failed_steps:
        print(f"Steps that failed: {failed_steps} (a sequence stopped early; see the report)")
    ramp_result = outcome.ramp
    sustained = ramp_result.max_sustained_users if ramp_result else None
    print(f"Max sustained users: {sustained if sustained is not None else ('none' if ramp_result else 'not measured (check only)')}"
          + (" (top of the ramp, not a limit)" if sustained is not None and ramp_result.stopped_because.startswith("reached the last level") else ""))


def save_baseline(args: argparse.Namespace, report_folder: Path) -> None:
    """Copy this run's report.json to where --baseline points."""
    baseline_path = resolve_baseline(args.baseline, Path(args.out))
    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(report_folder / "report.json", baseline_path)
    print(f"Baseline saved: {baseline_path}")


def run_command(args: argparse.Namespace) -> int:
    """Run check, load or run and return the exit code."""
    if args.label in ("", ".", "..") or "/" in args.label or "\\" in args.label:
        raise RunError("label must be a plain name with no slashes")
    config, registry, baseline = prepare(args)
    logs.logger.info("%s: target %s, label %s, seed %s, %d entry sequence(s)", args.command, safety.hide_credentials(config.target),
                     args.label, config.seed, len(config.entries))
    logs.logger.debug("config: %s", config.redacted())
    try:
        wait_for_target(config)
    except KeyboardInterrupt:
        print("Interrupted while waiting for the target; nothing to report.", file=sys.stderr)
        return 130
    outcome = run_phases(args, config, registry)
    current = report.build(config, outcome.check, outcome.ramp, label=args.label)
    comparison = compare.compare(baseline, current) if baseline else None
    path = report.write(current, Path(args.out) / args.label, comparison, grafana=grafana_url() if config.otlp_endpoint else None)
    logs.logger.info("report written to %s", path)
    print_summary(path, outcome)
    code, why = exit_code(outcome, config, args, baseline, current)
    if args.update_baseline and code not in (3, 130):
        save_baseline(args, path)
    if why:
        print(why, file=sys.stderr)
    return code
