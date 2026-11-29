"""Compare a run with a baseline report; regressions() is what a baseline gates on."""

import json
from pathlib import Path

SCHEMA_VERSION = 1  # the report.json format; report.build writes it
SLOWER_PERCENT = 20  # only labels rows in the markdown; never gates anything
MIN_EXTRA_QUERIES = 3  # a step regresses on queries only when it runs at least this many more...
QUERY_TOLERANCE_PERCENT = 10  # ...and more than this percent more
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}
SLOWER_MIN_MS = 10  # a change must also be this many ms to be labelled slower or faster


def load_baseline(path: Path) -> dict:
    """Read a saved report.json; raise ValueError saying what to do if it cannot be used."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as error:
        raise ValueError(f"Cannot read baseline {path}: {error}. Check the path, or run once and keep its report.json.") from error
    except ValueError as error:
        raise ValueError(f"Baseline {path} is not valid JSON: {error}. Point at a report.json written by crowdtest.") from error
    if not isinstance(data, dict) or not isinstance(data.get("schema_version"), int) or "label" not in data:
        raise ValueError(f"Baseline {path} is not a crowdtest report. Point at a report.json written by crowdtest.")
    if data["schema_version"] > SCHEMA_VERSION:
        raise ValueError(f"Baseline {path} uses report format {data['schema_version']}, newer than {SCHEMA_VERSION}. Upgrade crowdtest.")
    return data


def _change_percent(baseline: float | None, current: float | None) -> float | None:
    """Percent change from baseline to current, or None when the baseline is 0 or either side is missing."""
    if not baseline or current is None:
        return None
    return (current - baseline) / baseline * 100


def _ramp_timings(report: dict, key: str) -> dict[str, dict]:
    """Ramp timings for steps or sequences keyed by name; empty when the report has no ramp."""
    ramp = report.get("ramp") or {}
    return {item["name"]: item for item in ramp.get(key, [])}


def _check_timings(report: dict, key: str) -> dict[str, dict]:
    """Check-pass timings keyed by name (mean ms when a name repeats), shaped like ramp timings."""
    grouped: dict[str, list[float]] = {}
    for item in (report.get("check") or {}).get(key, []):
        grouped.setdefault(item["name"], []).append(item["ms"])
    return {name: {"p95_ms": sum(values) / len(values)} for name, values in grouped.items()}


def _verdict(change: float | None, before: float, after: float) -> str:
    """Slower or faster only when the change is big in percent and in ms, else same; a dash with no percentage."""
    if change is None:
        return "-"
    if abs(after - before) > SLOWER_MIN_MS:
        if change > SLOWER_PERCENT:
            return "slower"
        if change < -SLOWER_PERCENT:
            return "faster"
    return "same"


def _timing_rows(baseline: dict[str, dict], current: dict[str, dict]) -> list[dict]:
    """Rows for names on both sides, worst slowdown first (rows with no percentage last)."""
    # p95_* holds check-pass ms when the rows come from the check pass.
    rows = []
    for name in baseline.keys() & current.keys():
        before, after = baseline[name], current[name]
        change = _change_percent(before["p95_ms"], after["p95_ms"])
        rows.append({
            "name": name,
            "p95_baseline": before["p95_ms"], "p95_current": after["p95_ms"],
            "change_percent": change, "verdict": _verdict(change, before["p95_ms"], after["p95_ms"]),
        })
    rows.sort(key=lambda row: (row["change_percent"] is None, -(row["change_percent"] or 0), row["name"]))
    return rows


def _queries(report: dict) -> dict[str, int]:
    """Database queries per step from the check pass, keyed by step name."""
    steps = (report.get("check") or {}).get("steps", [])
    return {step["name"]: step["queries"] for step in steps if step.get("queries") is not None}


def _finding_ids(report: dict) -> set[str]:
    """Finding ids in the check pass."""
    return {finding["id"] for finding in (report.get("check") or {}).get("findings", [])}


def _gap_warnings(baseline: dict, current: dict) -> list[str]:
    """One plain-words warning per section that only one of the two runs has."""
    warnings = []
    for section, missing, other, other_only in (("check", "check", "ramp", "load only"), ("ramp", "load run", "check", "check only")):
        if not (baseline.get(section) or current.get(section)):
            continue  # neither run has it: nothing to compare and nothing lost
        for role, report in (("baseline", baseline), ("current run", current)):
            if not report.get(section):
                reason = f" (it was {other_only})" if report.get(other) else ""
                warnings.append(f"Not compared: {role} '{report.get('label')}' has no {missing}{reason}")
    return warnings


def _warnings(baseline: dict, current: dict) -> list[str]:
    """Reasons the comparison may mislead."""
    warnings = _gap_warnings(baseline, current)
    base_host, now_host = baseline.get("host") or {}, current.get("host") or {}
    if base_host.get("cpus") != now_host.get("cpus") or base_host.get("platform") != now_host.get("platform"):
        warnings.append("Different machine (CPUs or platform): load numbers are only comparable on the same machine or CI runner.")
    for name, report in (("baseline", baseline), ("current", current)):
        if (report.get("ramp") or {}).get("stopped_because", "").startswith("interrupted"):
            warnings.append(f"The {name} ramp was interrupted, so its numbers are partial.")
    return warnings


def regressions(baseline: dict, current: dict, fail_on: str = "high") -> list[str]:
    """Reasons the run is worse than its baseline: a broken sequence, a new finding at fail_on or worse, or clearly more queries."""
    if not current.get("check"):
        return []
    findings = current["check"]["findings"]
    found = []
    if fail_on != "never":
        known = _finding_ids(baseline)
        found = [f"{item['id']} (a sequence broke)" if item["id"].startswith("step-failed") else f"new {item['severity']} finding {item['id']}"
                 for item in findings
                 if item["id"].startswith("step-failed")
                 or (item["id"] not in known and SEVERITY_RANK.get(item["severity"], 0) >= SEVERITY_RANK[fail_on])]
    if not baseline.get("check"):
        return found
    before, after = _queries(baseline), _queries(current)
    for name in sorted(before.keys() & after.keys()):
        extra = after[name] - before[name]
        if extra >= MIN_EXTRA_QUERIES and after[name] > before[name] * (1 + QUERY_TOLERANCE_PERCENT / 100):
            found.append(f"{name} runs {extra} more queries ({before[name]} to {after[name]})")
    return found


def compare(baseline: dict, current: dict) -> dict:
    """Compare two reports by name; every part is plain data for the markdown and JSON."""
    # A section a run lacks is None, not empty; timing "source" is "ramp", else "check pass" when both have a check, else None.
    both_check = bool(baseline.get("check") and current.get("check"))
    both_ramp = bool(baseline.get("ramp") and current.get("ramp"))
    source, timings = None, _ramp_timings
    if both_ramp:
        source = "ramp"
    elif both_check:
        source, timings = "check pass", _check_timings
    base_steps, now_steps = (timings(baseline, "steps"), timings(current, "steps")) if source else ({}, {})
    base_seqs, now_seqs = (timings(baseline, "sequences"), timings(current, "sequences")) if source else ({}, {})
    base_names, now_names = set(base_steps) | set(base_seqs), set(now_steps) | set(now_seqs)
    capacity = None
    if both_ramp:
        base_users, now_users = baseline["ramp"].get("max_sustained_users"), current["ramp"].get("max_sustained_users")
        capacity = {"baseline": base_users, "current": now_users, "change_percent": _change_percent(base_users, now_users)}
    queries, findings = [], None
    if both_check:
        base_queries, now_queries = _queries(baseline), _queries(current)
        queries = [
            {"name": name, "baseline": base_queries[name], "current": now_queries[name]}
            for name in sorted(base_queries.keys() & now_queries.keys()) if base_queries[name] != now_queries[name]
        ]
        base_ids, now_ids = _finding_ids(baseline), _finding_ids(current)
        findings = {"new": sorted(now_ids - base_ids), "resolved": sorted(base_ids - now_ids)}
    return {
        "baseline_label": baseline.get("label"),
        "current_label": current.get("label"),
        "warnings": _warnings(baseline, current),
        "source": source,
        "capacity": capacity,
        "steps": _timing_rows(base_steps, now_steps),
        "sequences": _timing_rows(base_seqs, now_seqs),
        "queries": queries,
        "findings": findings,
        "only_in_baseline": sorted(base_names - now_names),
        "only_in_current": sorted(now_names - base_names),
    }
