"""The ramp: add simulated users in levels on an in-process Locust run, judge each level, stop when the limits are breached."""

import math
import time
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass

import gevent

from crowdtest import logs
from crowdtest.config import Config
from crowdtest.otel import Tracing
from crowdtest.results import LevelStats, RampResult, TimingStats
from crowdtest.sequences import Registry

EVENT_KINDS = ("SEQ", "TURN", "SIGNUP")  # our own timings; every other request type is a real request


@dataclass(frozen=True)
class RampPlan:
    """How long each level lasts and how it is judged. Seconds are of wall time; a level needs min_samples requests to be judged."""

    level_seconds: float
    warmup_seconds: float
    step_users: int
    min_samples: int
    max_levels: int | None = None


NORMAL = RampPlan(level_seconds=30.0, warmup_seconds=5.0, step_users=10, min_samples=100)
QUICK = RampPlan(level_seconds=10.0, warmup_seconds=5.0, step_users=10, min_samples=30, max_levels=3)  # 100 requests would leave 10 s levels unjudged


def percentile(values: list[float], percent: float) -> float:
    """Nearest-rank percentile of values (any order); 0.0 when empty."""
    if not values:
        return 0.0
    ordered = sorted(values)
    return ordered[max(math.ceil(percent / 100 * len(ordered)), 1) - 1]


def _timing(name: str, rows: list[tuple[float, bool]]) -> TimingStats:
    """Count, failures, p50 and p95 for one name from (ms, ok) rows."""
    times = [ms for ms, _ in rows]
    return TimingStats(name, len(rows), sum(1 for _, ok in rows if not ok), percentile(times, 50), percentile(times, 95))


def _level(users: int, rows: list[tuple[float, bool]], seconds: float, config: Config, min_samples: int) -> LevelStats:
    """Summarise one level's ordinary requests over the real measured window and judge it against the limits."""
    timing = _timing("", rows)
    failure_percent = 100 * timing.failures / timing.count if rows else 0.0
    judged = timing.count >= min_samples
    over_limit = judged and (timing.p95_ms > config.p95_ms or failure_percent > config.fail_percent)
    return LevelStats(users, timing.count, timing.failures, timing.count / seconds if seconds > 0 else 0.0, timing.p50_ms,
                      timing.p95_ms, failure_percent, over_limit, judged)


def _stop_reason(levels: list[LevelStats]) -> str:
    """Why to stop after the last level, or '' to carry on."""
    if len(levels) >= 2 and levels[-1].over_limit and levels[-2].over_limit:
        return f"two levels in a row ({levels[-2].users} and {levels[-1].users} users) went over the limits"
    return ""


def _user_counts(max_users: int, plan: RampPlan) -> list[int]:
    """The number of users held at each level: steps of plan.step_users up to max_users."""
    return [*range(plan.step_users, max_users, plan.step_users), max_users][:plan.max_levels]


class _Run:
    """One ramp in progress: the Locust runner, the state its users share and the request events kept per level."""

    def __init__(self, config: Config, registry: Registry, tracing: Tracing | None) -> None:
        """Build the Locust environment and start listening for request events."""
        # Imported lazily because only the ramp needs locust (it is already patched in crowdtest/__init__.py).
        from locust.env import Environment

        from crowdtest.locust_user import RunState, make_user_class

        self.config = config
        self.state = RunState()
        self.environment = Environment(user_classes=[make_user_class(config, registry, self.state, tracing)], host=config.target)
        self.runner = self.environment.create_local_runner()
        self.level = -1
        self.measure_from = 0.0
        self.samples: dict[int, list[tuple[str, str, float, bool]]] = defaultdict(list)  # level -> (request_type, name, ms, ok)
        self.environment.events.request.add_listener(self.record)

    def record(self, request_type: str, name: str, response_time: float, exception=None, **_ignored) -> None:
        """Keep one request event unless it falls in a level's warm-up (which includes the spawn time)."""
        if time.monotonic() >= self.measure_from:
            self.samples[self.level].append((request_type, name, response_time, exception is None))

    def hold(self, index: int, users: int, previous_users: int, plan: RampPlan) -> float:
        """Spawn up to users, keep them running for the level (or until a user stops the run) and return the measured seconds."""
        spawn_seconds = (users - previous_users) / self.config.spawn_rate
        start = time.monotonic()
        self.level, self.measure_from = index, start + spawn_seconds + plan.warmup_seconds
        self.runner.start(users, spawn_rate=self.config.spawn_rate)
        while time.monotonic() - start < spawn_seconds + plan.level_seconds and not self.state.stopping:
            gevent.sleep(0.1)
        return time.monotonic() - self.measure_from

    def level_rows(self, index: int) -> list[tuple[float, bool]]:
        """(ms, ok) for each ordinary request of one level."""
        return [(ms, ok) for kind, _, ms, ok in self.samples[index] if kind not in EVENT_KINDS]

    def close(self) -> None:
        """Stop the users and the event listener."""
        self.runner.quit()
        self.environment.events.request.remove_listener(self.record)
        gevent.sleep(0)


def _climb(run: _Run, plan: RampPlan, counts: list[int], result: RampResult, on_level: Callable[[LevelStats], None] | None) -> str:
    """Hold each level in turn, judge it, and return why the ramp stopped."""
    previous_users = 0
    for index, users in enumerate(counts):
        logs.logger.info("level %d of %d: %d users", index + 1, len(counts), users)
        window = run.hold(index, users, previous_users, plan)
        previous_users = users
        if run.state.stopping:
            return ""
        stats = _level(users, run.level_rows(index), window, run.config, plan.min_samples)
        result.levels.append(stats)
        if on_level:
            on_level(stats)
        if reason := _stop_reason(result.levels):
            return reason
    return f"reached the last level ({counts[-1]} users)"


def _summarise(result: RampResult, run: _Run, reason: str, plan: RampPlan) -> None:
    """Fill in why it stopped, the highest sustained level, and the per-step, per-sequence and turn timings."""
    result.stopped_because = run.state.stop_reason or reason
    logs.logger.info("ramp finished: %s", result.stopped_because)
    result.crashed = bool(run.state.stop_reason)
    unjudged = sum(not level.judged for level in result.levels)
    if unjudged:
        result.stopped_because += f" ({unjudged} level(s) had fewer than {plan.min_samples} requests and were not judged)"
    for level in result.levels:
        if level.over_limit:
            break
        if level.judged:
            result.max_sustained_users = level.users

    steps, sequences = defaultdict(list), defaultdict(list)
    for kind, name, ms, ok in (row for rows in run.samples.values() for row in rows):
        if kind == "TURN":
            result.turns += 1
            result.failed_turns += not ok
        elif kind == "SEQ":
            sequences[name].append((ms, ok))
        elif kind != "SIGNUP":
            steps[name].append((ms, ok))
    result.steps = [_timing(name, rows) for name, rows in sorted(steps.items())]
    result.sequences = [_timing(name, rows) for name, rows in sorted(sequences.items())]


def run_ramp(config: Config, registry: Registry, *, quick: bool = False,
             on_level: Callable[[LevelStats], None] | None = None, tracing: Tracing | None = None) -> RampResult:
    """Run the ramp against config.target and return its result. A SafetyRefusal from user code is re-raised."""
    plan = QUICK if quick else NORMAL
    run = _Run(config, registry, tracing)
    result = RampResult(p95_limit_ms=config.p95_ms, fail_limit_percent=config.fail_percent, level_seconds=plan.level_seconds)
    reason = ""
    try:
        reason = _climb(run, plan, _user_counts(config.max_users, plan), result, on_level)
    except KeyboardInterrupt:
        reason = "interrupted"
        result.interrupted = True
    finally:
        run.close()
    if run.state.refusal:
        raise run.state.refusal
    if run.state.signup_failures:
        result.notes.append(f"{run.state.signup_failures} simulated user(s) could not sign up and stopped")
    _summarise(result, run, reason, plan)
    return result
