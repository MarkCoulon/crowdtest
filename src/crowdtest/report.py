"""Build the report dictionary and render it as report.json and report.md."""

import json
import os
import platform
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from crowdtest.compare import SCHEMA_VERSION, SEVERITY_RANK
from crowdtest.config import Config
from crowdtest.nplus1 import is_off_note
from crowdtest.results import CheckResult, RampResult

TOP = 15
LOW_ROWS_SHOWN = 15
STEPS_SHOWN = 3


def build(config: Config, check: CheckResult | None, ramp: RampResult | None, *, label: str) -> dict:
    """Assemble one report: run metadata, the redacted config and the check and ramp results."""
    redacted = config.redacted()
    return {
        "schema_version": SCHEMA_VERSION,
        "label": label,
        "created": datetime.now(UTC).isoformat(timespec="seconds"),
        "target": redacted["target"],
        "host": {"cpus": os.cpu_count(), "platform": platform.platform(), "python": platform.python_version()},
        "config": redacted,
        "check": asdict(check) if check else None,
        "ramp": asdict(ramp) if ramp else None,
    }


def write(report: dict, directory: Path, comparison: dict | None = None, *, grafana: str | None = None) -> Path:
    """Write report.json and report.md into directory (created if needed) and return it."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    for name, text in (("report.json", json.dumps(report, indent=2, sort_keys=True)), ("report.md", render_markdown(report, comparison, grafana=grafana))):
        partial = directory / f"{name}.partial"
        partial.write_text(text, encoding="utf-8")
        partial.replace(directory / name)  # a crash never leaves a half-written report
    return directory


def _cell(value: object) -> str:
    """One table cell: pipes escaped and newlines flattened so the row stays on one line."""
    text = str(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ")
    return text.replace("<", "&lt;").replace(">", "&gt;").replace("[", "\\[")  # target-derived text must not become a link or tag


def _table(headers: list[str], rows: list[list]) -> list[str]:
    """Markdown table lines."""
    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    lines += ["| " + " | ".join(_cell(cell) for cell in row) + " |" for row in rows]
    return lines


def _ms(value: float | None) -> str:
    """Milliseconds as a whole number, or a dash."""
    return "-" if value is None else f"{value:.0f}"


def _percent(value: float | None) -> str:
    """A signed percentage, or a dash."""
    return "-" if value is None else f"{value:+.0f}%"


def _n_plus_one_steps(check: dict) -> set[str]:
    """Step names that have an N+1 finding."""
    return {finding["where"] for finding in check["findings"] if finding["id"].startswith("n-plus-one:")}


def _has_content(comparison: dict | None) -> bool:
    """True when the comparison has something to show beyond warnings."""
    if not comparison:
        return False
    findings = comparison["findings"]
    return bool(
        comparison["steps"] or comparison["sequences"] or comparison["queries"] or comparison["only_in_baseline"]
        or comparison["only_in_current"] or (findings and (findings["new"] or findings["resolved"])))


def _comparison_headline(comparison: dict | None) -> str | None:
    """The one comparison line for the verdict block, or None when there is nothing to say."""
    if not comparison:
        return None
    parts = []
    capacity = comparison["capacity"]
    if capacity and capacity["baseline"] is not None and capacity["current"] is not None:
        parts.append(f"capacity {capacity['baseline']} -> {capacity['current']} users ({_percent(capacity['change_percent'])})")
    findings = comparison["findings"]
    if findings:
        parts.append(f"{len(findings['new'])} new and {len(findings['resolved'])} resolved findings")
    return f"Against {comparison['baseline_label']}: " + ", ".join(parts) + "." if parts else None


def _is_failed_step(item: dict) -> bool:
    """Whether a finding is a step-failed one: a sequence that stopped before the end."""
    return item["id"].startswith("step-failed")


def _failed_steps(check: dict) -> list[dict]:
    """The step-failed findings."""
    return [item for item in check["findings"] if _is_failed_step(item)]


def _verdict_block(report: dict, comparison: dict | None) -> list[str]:
    """The verdict block at the top: what a release manager needs before reading on."""
    lines = []
    check, ramp = report.get("check"), report.get("ramp")
    if check and (failed := _failed_steps(check)):
        lines.append(f"- Steps that failed: {len(failed)} ({_step_list([item['where'] for item in failed])}).")
    if check:
        serious = [item for item in check["findings"] if item["severity"] in ("high", "medium") and not _is_failed_step(item)]
        serious.sort(key=lambda item: -SEVERITY_RANK[item["severity"]])
        worst = ", ".join(item["id"] for item in serious[:2])
        lines.append(f"- High and medium findings: {len(serious)}" + (f" (worst: {worst})." if serious else "."))
    if ramp:
        users = ramp["max_sustained_users"]
        lines.append(f"- Max sustained users: {users if users is not None else 'none'}. Ramp stopped because: {ramp['stopped_because'] or 'unknown'}.")
    if check:
        skipped = any(is_off_note(note) for note in check.get("notes", []))
        lines.append("- N+1 check: skipped (set `database:` in crowdtest.yaml to turn it on; see Notes)." if skipped
                     else f"- Steps with N+1: {len(_n_plus_one_steps(check))}.")
    headline = _comparison_headline(comparison)
    if headline:
        lines.append(f"- {headline}")
    return ["## Verdict", ""] + lines + ["- Details below; the full list is in report.json."]


def _kind(finding_id: str) -> str:
    """The finding id up to the first colon; cookie and header ids keep their name so each gets its own row."""
    parts = finding_id.split(":")
    return ":".join(parts[:2]) if parts[0] in ("cookie", "missing-header") and len(parts) > 1 else parts[0]


def _step_list(steps: list[str]) -> str:
    """Up to three step names, then 'and N more'."""
    unique = list(dict.fromkeys(steps))
    shown = ", ".join(unique[:STEPS_SHOWN])
    return shown + (f" and {len(unique) - STEPS_SHOWN} more" if len(unique) > STEPS_SHOWN else "")


def _failed(check: dict) -> list[str]:
    """Steps that failed section, or nothing when every sequence finished."""
    failed = _failed_steps(check)
    if not failed:
        return []
    rows = [[item["where"], item["message"]] for item in failed]
    return ["## Steps that failed", ""] + _table(["Step", "What happened"], rows) + ["", f"Fix: {failed[0]['hint']}", ""]


def _security(check: dict) -> list[str]:
    """Security smoke check section: one row per severity and kind, low findings collapsed when many."""
    lines = ["## Security smoke check", ""]
    findings = [item for item in check["findings"] if not _is_failed_step(item)]
    if not findings:
        return lines + ["No findings.", ""]
    groups: dict[tuple[str, str], list[dict]] = {}
    for item in findings:
        groups.setdefault((item["severity"], _kind(item["id"])), []).append(item)
    ordered = sorted(groups.items(), key=lambda entry: -SEVERITY_RANK[entry[0][0]])
    low_rows = [entry for entry in ordered if entry[0][0] == "low"]
    collapse = len(low_rows) > LOW_ROWS_SHOWN
    shown = [entry for entry in ordered if not (collapse and entry[0][0] == "low")]
    rows = [[severity, kind, _step_list([item["where"] for item in items]), items[0]["message"]] for (severity, kind), items in shown]
    lines += _table(["Severity", "Kind", "Steps", "Message"], rows)
    if collapse:
        count = sum(len(items) for _, items in low_rows)
        lines += ["", f"{count} low findings (full list in report.json)."]
    lines += ["", "Hints:"]
    seen = set()
    for (_, kind), items in shown:
        hint = next((item["hint"] for item in items if item["hint"]), "")
        if hint and kind not in seen:
            seen.add(kind)
            lines.append(f"- {kind}: {_cell(hint)}")
    return lines + [""]


def _queries(check: dict) -> list[str]:
    """Database queries section, or nothing when no step has a query count."""
    counted = [step for step in check["steps"] if step["queries"] is not None]
    if not counted:
        return []
    flagged = _n_plus_one_steps(check)
    counted.sort(key=lambda step: -step["queries"])
    rows = [[step["name"], step["queries"], "N+1" if step["name"] in flagged else ""] for step in counted[:TOP]]
    return ["## Database queries", ""] + _table(["Step", "Queries", "N+1"], rows) + [""]


def _load(ramp: dict) -> list[str]:
    """Load section."""
    lines = ["## Load", ""]
    rows = []
    for level in ramp["levels"]:
        status = "not judged" if not level["judged"] else "over limit" if level["over_limit"] else "ok"
        rows.append([level["users"], level["requests"], f"{level['rps']:.1f}", _ms(level["p50_ms"]), _ms(level["p95_ms"]),
                     f"{level['failure_percent']:.1f}", status])
    lines += _table(["Users", "Requests", "rps", "p50 ms", "p95 ms", "Failure %", "Status"], rows) if rows else ["No levels ran."]
    lines += [
        "",
        f"Stopped because: {ramp['stopped_because'] or 'unknown'}.",
        f"Limits: p95 under {ramp['p95_limit_ms']:.0f} ms, failures under {ramp['fail_limit_percent']}%, each level held {ramp['level_seconds']:.0f} s.",
        f"Failed turns / turns: {ramp['failed_turns']} / {ramp['turns']}.",
        "",
    ]
    return lines


def _timing_row(item: dict) -> list:
    """One table row for a step or sequence timing."""
    return [item["name"], item["count"], item["failures"], _ms(item["p50_ms"]), _ms(item["p95_ms"])]


def _timings(ramp: dict) -> list[str]:
    """Timings by step and by named sequence."""
    lines = ["## Timings", "", "By step (slowest p95 first):", ""]
    steps = sorted(ramp["steps"], key=lambda item: -item["p95_ms"])[:TOP]
    headers = ["Name", "Count", "Failures", "p50 ms", "p95 ms"]
    lines += _table(headers, [_timing_row(item) for item in steps]) + ["", "By sequence:", ""]
    sequences = sorted(ramp["sequences"], key=lambda item: -item["p95_ms"])
    return lines + _table(headers, [_timing_row(item) for item in sequences]) + [""]


def _comparison(comparison: dict) -> list[str]:
    """Comparison with baseline section; the caller checks it has content."""
    lines = ["## Comparison with baseline", "", f"Baseline: {comparison['baseline_label']}. This run: {comparison['current_label']}.", ""]
    unit = "check pass ms" if comparison["source"] == "check pass" else "p95 ms"
    for title, key in (("Steps", "steps"), ("Sequences", "sequences")):
        rows = [[row["name"], _ms(row["p95_baseline"]), _ms(row["p95_current"]), _percent(row["change_percent"]), row["verdict"]]
                for row in comparison[key][:TOP]]
        if rows:
            lines += [f"{title} ({unit}):", ""] + _table(["Name", "Baseline", "Current", "Change", "Verdict"], rows) + [""]
    if comparison["queries"]:
        rows = [[row["name"], row["baseline"], row["current"]] for row in comparison["queries"]]
        lines += ["Queries that changed:", ""] + _table(["Step", "Baseline", "Current"], rows) + [""]
    findings = comparison["findings"]
    if findings and (findings["new"] or findings["resolved"]):
        lines.append(f"New findings: {', '.join(findings['new']) or 'none'}.")
        lines.append(f"Resolved findings: {', '.join(findings['resolved']) or 'none'}.")
    if comparison["only_in_baseline"]:
        lines.append(f"Only in baseline: {', '.join(comparison['only_in_baseline'])}.")
    if comparison["only_in_current"]:
        lines.append(f"Only in this run: {', '.join(comparison['only_in_current'])}.")
    return lines + [""]


def _notes(report: dict, comparison: dict | None, grafana: str | None) -> list[str]:
    """Notes section, or nothing when there are none."""
    notes = list((report.get("check") or {}).get("notes", [])) + list((report.get("ramp") or {}).get("notes", []))
    notes += (comparison or {}).get("warnings", [])
    if grafana:
        notes.append(f"Traces: open {grafana}, go to Explore, choose Tempo, filter service `crowdtest` and label `{report['label']}`. "
                     "Spans named crowdtest are measured from the outside. Spans from your app appear in the same trace "
                     "only if your app is instrumented with OpenTelemetry.")
    if not notes:
        return []
    return ["## Notes", ""] + [f"- {_cell(note)}" for note in notes] + [""]


def render_markdown(report: dict, comparison: dict | None = None, *, grafana: str | None = None) -> str:
    """Render the report as one plain-words markdown document."""
    label = " ".join(str(report["label"]).split())
    lines = [f"# crowdtest report: {label}", "", f"Target: {report['target']}", f"Date: {report['created']}", ""]
    lines += _verdict_block(report, comparison) + [""]
    if report.get("check"):
        lines += _failed(report["check"]) + _security(report["check"]) + _queries(report["check"])
    if report.get("ramp"):
        lines += _load(report["ramp"]) + _timings(report["ramp"])
    if _has_content(comparison):
        lines += _comparison(comparison)
    lines += _notes(report, comparison, grafana)
    return "\n".join(lines).rstrip() + "\n"
