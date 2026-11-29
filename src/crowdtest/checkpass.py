"""The check pass: each entry sequence played once, one request at a time, collecting findings and query counts."""

import time
from collections.abc import Sequence
from functools import partial
from typing import Any
from urllib.parse import urlsplit

import requests

from crowdtest import logs, passive
from crowdtest.accounts import make_user
from crowdtest.config import Config
from crowdtest.nplus1 import NPlusOne, stopped_note
from crowdtest.otel import Tracing
from crowdtest.results import CheckResult, Finding, SequenceTiming, StepRecord
from crowdtest.safety import SafetyRefusal, check_url
from crowdtest.sequences import Registry, SequenceError, crash_location
from crowdtest.steps import Response, run_turn
from crowdtest.transport import HttpTransport

INTERRUPTED_NOTE = "interrupted: partial results"


class _Recording:
    """Wraps a transport: times each step, counts its database statements and appends a StepRecord."""

    def __init__(self, inner: HttpTransport, result: CheckResult, nplus1: NPlusOne | None, repeat_limit: int) -> None:
        """Keep the inner transport and where records go."""
        self.inner = inner
        self.result = result
        self.nplus1 = nplus1
        self.repeat_limit = repeat_limit

    def send(self, method: str, path_or_url: str, *, name: str, data: dict | None = None,
             json: Any = None, headers: dict | None = None, expected: tuple = ()) -> Response:
        """Send through the inner transport, then record the step and any N+1 finding."""
        before = self._snapshot()
        started = time.perf_counter()
        response = self.inner.send(method, path_or_url, name=name, data=data, json=json, headers=headers, expected=expected)
        milliseconds = (time.perf_counter() - started) * 1000
        record = StepRecord(name, response.status, milliseconds, error=response.text if response.status == 0 else "")
        self.result.steps.append(record)
        after = self._snapshot() if before is not None else None
        if before is None or after is None:
            return response
        record.queries, statement, repeated = self.nplus1.measure(before, after)
        if repeated >= self.repeat_limit:
            self.result.findings.append(Finding(
                f"n-plus-one:{name}", "medium", name, f"One statement ran {repeated} times in this step: {statement}",
                "Fetch the related rows in one query (join or prefetch) instead of one query per row."))
        return response

    def _snapshot(self) -> dict | None:
        """A snapshot, or None when counting is off; a failed read turns counting off with a note."""
        if self.nplus1 is None:
            return None
        try:
            return self.nplus1.snapshot()
        except Exception as error:
            self.nplus1 = None
            self.result.notes.append(stopped_note(error))
            return None


def _failure(result: CheckResult, outcome, entry: str) -> None:
    """Add a loud step-failed finding for a turn that did not finish."""
    where = outcome.failed_step or entry
    if outcome.error:
        message = f"Sequence '{entry}' is broken: {outcome.error}"
    else:
        last = next((step for step in reversed(result.steps) if step.name == where), None)
        shown = last.status if last and last.status else f"no response ({last.error})" if last and last.error else "no response"
        ran_in = where.split(": ", 1)[0]  # the sequence the step literally ran in, which may be a used one
        label = f"'{entry}'" if ran_in == entry else f"'{ran_in}' (inside {entry})"
        message = f"Sequence {label} stopped at '{where}', which returned {shown} instead of what the step expected."
    logs.logger.warning("step failed: %s", message)
    result.findings.append(Finding(f"step-failed:{where}", "high", where, message,
                                   "Fix the sequence or the test account so it plays cleanly, then run again."))


def run_check_pass(config: Config, registry: Registry, *, nplus1: NPlusOne | None = None, notes: Sequence[str] = (),
                   tracing: Tracing | None = None) -> CheckResult:
    """Play signup (if set) then each entry once as one user and return steps, timings, findings and notes. The caller opens nplus1 and passes its setup notes."""
    result = CheckResult(notes=list(notes))
    observed: list[tuple[str, requests.Response]] = []
    http = HttpTransport(requests.Session(), config.target, partial(check_url, allow=config.allow), verify=config.verify_tls, allow=config.allow,
                         observer=lambda name, response: observed.append((name, response)), tracing=tracing)
    transport = _Recording(http, result, nplus1, config.repeat_limit)
    user = make_user(0, config.seed, config.accounts)

    def play(name: str) -> bool:
        """Play one sequence, add a step-failed finding if it broke, and say whether it finished."""
        try:
            outcome = run_turn(registry, name, user, transport, force_branches=True,
                               sequence_span=tracing.sequence if tracing else None,
                               on_sequence=lambda seq, seconds, ok: result.sequences.append(SequenceTiming(seq, seconds * 1000, ok)))
        except SafetyRefusal:
            raise
        except Exception as error:
            raise SequenceError(f"sequence {name!r} raised {type(error).__name__}: {error}{crash_location(error)}; fix the sequence and re-run") from error
        if not outcome.ok:
            _failure(result, outcome, name)
        return outcome.ok

    signup = config.accounts.signup if config.accounts else None
    try:
        if not (signup and not play(signup)):
            for entry in sorted(config.entries):
                play(entry)
    except KeyboardInterrupt:
        result.notes.append(INTERRUPTED_NOTE)
    https = urlsplit(config.target).scheme == "https"
    result.findings.extend(passive.scan(observed, https=https))
    result.findings = [item for item in result.findings
                       if item.id.startswith("step-failed") or item.id not in config.ignore]
    return result
