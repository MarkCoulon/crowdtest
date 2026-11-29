"""The Locust user class the ramp runs: each simulated user rolls turns and reports sequence and turn timings."""

import itertools
import time
from dataclasses import dataclass, field
from functools import partial

from locust import HttpUser, between, task

from crowdtest import logs
from crowdtest.accounts import make_user
from crowdtest.config import Config
from crowdtest.otel import Tracing
from crowdtest.safety import SafetyRefusal, check_url
from crowdtest.sequences import Registry, crash_location
from crowdtest.steps import pick_entry, run_turn
from crowdtest.transport import HttpTransport


@dataclass
class RunState:
    """Shared by every simulated user of one run: the index counter and the reason to stop everything, if any."""

    indexes: itertools.count = field(default_factory=itertools.count)
    refusal: SafetyRefusal | None = None
    stop_reason: str = ""
    signup_failures: int = 0

    @property
    def stopping(self) -> bool:
        """True once a user hit a refusal or a sequence raised an unexpected exception."""
        return self.refusal is not None or bool(self.stop_reason)


def make_user_class(config: Config, registry: Registry, state: RunState,
                    tracing: Tracing | None = None) -> type[HttpUser]:
    """Build the HttpUser subclass for this config; state is shared by all its users."""
    guard = partial(check_url, allow=config.allow)

    class SimulatedUser(HttpUser):
        """One simulated user playing turns against the target."""

        host = config.target
        wait_time = between(config.think_min, config.think_max)

        def on_start(self) -> None:
            """Take an index, build the user and transport, and play the signup sequence once if there is one."""
            # A user whose signup failed stays idle: stopping it would make Locust spawn a replacement that fails too.
            self.sim = make_user(next(state.indexes), config.seed, config.accounts)
            self.transport = HttpTransport(self.client, config.target, guard, verify=config.verify_tls, locust=True,
                                           tracing=tracing, allow=config.allow)
            self.signed_up = True
            if config.accounts and config.accounts.signup and not self.play(config.accounts.signup, "SIGNUP"):
                state.signup_failures += 1
                self.signed_up = False

        def fire(self, request_type: str, name: str, seconds: float, ok: bool) -> None:
            """Report one timing through Locust's request event."""
            self.environment.events.request.fire(
                request_type=request_type, name=name, response_time=seconds * 1000, response_length=0,
                exception=None if ok else Exception(f"{name} failed"), context={})

        def play(self, entry: str, kind: str = "TURN") -> bool:
            """Play one entry sequence and report it as kind; stop the run on a refusal or a raised exception."""
            begin = time.perf_counter()
            try:
                result = run_turn(registry, entry, self.sim, self.transport,
                                  on_sequence=lambda name, seconds, ok: self.fire("SEQ", name, seconds, ok),
                                  sequence_span=tracing.sequence if tracing else None)
            except SafetyRefusal as refusal:
                state.refusal = state.refusal or refusal
                return False
            except Exception as error:
                if not state.stop_reason:  # every user hits the same bug; show it once
                    logs.logger.exception("sequence %s raised", entry)
                    state.stop_reason = (f"sequence {entry!r} raised {type(error).__name__}: {error}{crash_location(error)}; "
                                         "fix the sequence and re-run")
                self.fire(kind, entry, time.perf_counter() - begin, False)
                return False
            self.fire(kind, entry, time.perf_counter() - begin, result.ok)
            return result.ok

        @task
        def turn(self) -> None:
            """Roll an entry sequence by weight and play it."""
            if state.stopping or not self.signed_up:
                return
            self.play(pick_entry(self.sim.rng, config.entries))

    return SimulatedUser
