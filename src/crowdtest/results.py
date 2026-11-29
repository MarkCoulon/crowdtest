"""Plain result types shared by the check pass, the ramp, the report and the comparison. All times are milliseconds."""

from dataclasses import dataclass, field


@dataclass
class Finding:
    """One security or query problem: a stable id (kind plus place), how bad it is, which step showed it, how to fix it."""

    id: str
    severity: str
    where: str
    message: str
    hint: str = ""


@dataclass
class StepRecord:
    """One request made in the check pass: its stats name, status (0 = no response), milliseconds and database queries if counted."""

    name: str
    status: int
    ms: float
    queries: int | None = None
    error: str = ""  # why there was no response, when status is 0


@dataclass
class SequenceTiming:
    """How long one named sequence took on one invocation, whether it ran as an entry or inside another."""

    name: str
    ms: float
    ok: bool


@dataclass
class CheckResult:
    """Everything the check pass learned: steps, sequence timings, findings and notes about checks that were skipped."""

    steps: list[StepRecord] = field(default_factory=list)
    sequences: list[SequenceTiming] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class LevelStats:
    """One ramp level: users held, requests, failures, throughput, response times, whether it had enough samples to judge and whether it breached a limit."""

    users: int
    requests: int
    failures: int
    rps: float
    p50_ms: float
    p95_ms: float
    failure_percent: float
    over_limit: bool
    judged: bool = True


@dataclass
class TimingStats:
    """Count, failures and response times for one name (a step or a named sequence) over the whole ramp."""

    name: str
    count: int
    failures: int
    p50_ms: float
    p95_ms: float


@dataclass
class RampResult:
    """The ramp outcome: levels, the limits used, the highest level under them, per-step and per-sequence timings, and notes."""

    levels: list[LevelStats] = field(default_factory=list)
    max_sustained_users: int | None = None
    stopped_because: str = ""
    interrupted: bool = False
    crashed: bool = False  # a sequence raised an exception and stopped the ramp
    p95_limit_ms: float = 0.0
    fail_limit_percent: float = 0.0
    level_seconds: float = 0.0
    steps: list[TimingStats] = field(default_factory=list)
    sequences: list[TimingStats] = field(default_factory=list)
    turns: int = 0
    failed_turns: int = 0
    notes: list[str] = field(default_factory=list)
