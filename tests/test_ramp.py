"""Tests for the ramp against the stdlib demo server, plus the percentile helper and the refusal path."""

import unittest
from dataclasses import replace
from unittest import mock

from crowdtest import ramp as ramp_module
from crowdtest.config import AccountsConfig, Config
from crowdtest.demo import demo_server
from crowdtest.ramp import RampPlan, _stop_reason, percentile
from crowdtest.results import LevelStats
from crowdtest.safety import SafetyRefusal
from crowdtest.sequences import Registry
from crowdtest.steps import get, submit, use

FAST = RampPlan(level_seconds=0.5, warmup_seconds=0.05, step_users=1, min_samples=1)


def run_ramp(config: Config, registry: Registry, plan: RampPlan = FAST, *, quick: bool = False):
    """Run the ramp with plan standing in for the normal (or quick) levels, so a test takes seconds."""
    with mock.patch.object(ramp_module, "QUICK" if quick else "NORMAL", plan):
        return ramp_module.run_ramp(config, registry, quick=quick)


def make_registry() -> Registry:
    """A login sequence and a browse sequence that uses it."""
    registry = Registry()

    @registry.sequence("login")
    def login(user) -> None:
        """Log in with the pattern account."""
        submit("/login/", set={"username": user.username, "password": user.password})

    @registry.sequence("browse")
    def browse(user) -> None:
        """Log in, then list items."""
        use("login")
        get("/items/")

    return registry


def make_config(target: str, **changes) -> Config:
    """A one-user config with short think times."""
    settings = {"target": target, "entries": {"browse": 1}, "max_users": 3, "think_min": 0.05, "think_max": 0.1,
                "spawn_rate": 10, "accounts": AccountsConfig(pattern="user{index}", password="pw")}
    return Config(**{**settings, **changes})


class RampTest(unittest.TestCase):
    """The ramp end to end."""

    def test_levels_steps_sequences_and_turns_are_recorded(self) -> None:
        """A healthy run records levels, named steps, the nested login sequence and turns."""
        with demo_server() as target:
            result = run_ramp(make_config(target, max_users=1), make_registry())
        self.assertEqual([level.users for level in result.levels], [1])
        self.assertIn("browse: GET /items/", [step.name for step in result.steps])
        self.assertIn("login", [timing.name for timing in result.sequences])
        self.assertGreater(result.turns, 0)
        self.assertEqual(result.max_sustained_users, 1)
        self.assertTrue(result.stopped_because)

    def test_two_breaches_in_a_row_stop_the_ramp(self) -> None:
        """With an impossible p95 limit the ramp stops after two levels and sustains nobody."""
        with demo_server() as target:
            result = run_ramp(make_config(target, max_users=2, p95_ms=0.001, accounts=None, entries={"home": 1}),
                              self.home_registry())
        self.assertEqual(len(result.levels), 2)
        self.assertTrue(all(level.over_limit for level in result.levels))
        self.assertIsNone(result.max_sustained_users)
        self.assertIn("two levels in a row", result.stopped_because)

    @staticmethod
    def home_registry() -> Registry:
        """One sequence that just gets the home page."""
        registry = Registry()

        @registry.sequence("home")
        def home(user) -> None:
            """Get the home page."""
            get("/")

        return registry

    def test_result_carries_limits_and_judged_flag(self) -> None:
        """Limits and level seconds are filled in, and a level under min_samples is not judged or over the limit."""
        with demo_server() as target:
            result = run_ramp(make_config(target, max_users=1, p95_ms=0.001), make_registry(),
                              replace(FAST, min_samples=10**6))
        self.assertEqual((result.p95_limit_ms, result.fail_limit_percent, result.level_seconds), (0.001, 1.0, FAST.level_seconds))
        self.assertFalse(result.interrupted)
        self.assertFalse(result.levels[0].judged)
        self.assertFalse(result.levels[0].over_limit)
        self.assertIsNone(result.max_sustained_users)

    def test_dead_server_is_not_healthy(self) -> None:
        """Nothing listening: failures are counted and nobody is sustained."""
        result = run_ramp(make_config("http://127.0.0.1:1", max_users=1, accounts=None, entries={"home": 1}),
                          self.home_registry())
        self.assertGreater(result.levels[0].failure_percent, 0)
        self.assertIsNone(result.max_sustained_users)

    def test_failed_signup_stops_users_and_adds_a_note(self) -> None:
        """A signup that fails stops the user, adds one note and does not count as a turn."""
        registry = self.home_registry()

        @registry.sequence("signup")
        def signup(user) -> None:
            """Fail by asking for a page that does not exist."""
            get("/no-such-page/")

        with demo_server() as target:
            result = run_ramp(make_config(target, max_users=2, accounts=AccountsConfig(signup="signup"),
                                          entries={"home": 1}), registry)
        # Two levels (1 then 2 users): a user that failed to sign up must stay stopped, not be respawned.
        self.assertEqual(result.notes, ["2 simulated user(s) could not sign up and stopped"])
        self.assertEqual(result.turns, 0)

    def test_a_raising_sequence_stops_the_run_naming_it_and_logs_once(self) -> None:
        """Every user hits the same bug at once; the reason names the sequence and the traceback prints once."""
        registry = Registry()

        @registry.sequence("home")
        def home(user) -> None:
            """Wait on the network, then crash."""
            get("/")
            raise KeyError("boom")

        with demo_server() as target, self.assertLogs("crowdtest", "ERROR") as logs:
            result = run_ramp(make_config(target, max_users=3, accounts=None, entries={"home": 1}), registry,
                              replace(FAST, step_users=3))
        self.assertIn("sequence 'home' raised KeyError", result.stopped_because)
        self.assertEqual(len(logs.records), 1)
        self.assertTrue(result.crashed)

    def test_quick_judges_levels_from_30_requests(self) -> None:
        """--quick lowers the sample floor to 30, a normal run keeps 100."""
        self.assertEqual((ramp_module.QUICK.min_samples, ramp_module.NORMAL.min_samples), (30, 100))
        for quick in (True, False):
            plan = replace(ramp_module.QUICK if quick else ramp_module.NORMAL, level_seconds=0.5, warmup_seconds=0.05, step_users=1)
            with demo_server() as target, mock.patch("crowdtest.ramp._level", wraps=ramp_module._level) as level:
                run_ramp(make_config(target, max_users=1), make_registry(), plan, quick=quick)
            self.assertEqual(level.call_args.args[-1], plan.min_samples)

    def test_only_two_levels_over_the_limits_stop_the_ramp(self) -> None:
        """Flat throughput never stops the ramp; two over-limit levels in a row do, one does not."""
        def level(users: int, over_limit: bool) -> LevelStats:
            """A level with the same throughput as every other."""
            return LevelStats(users, 10, 0, 5.0, 1.0, 1.0, 0.0, over_limit, True)

        self.assertEqual(_stop_reason([level(1, False), level(2, False), level(3, False), level(4, False)]), "")
        self.assertEqual(_stop_reason([level(1, False), level(2, True)]), "")
        self.assertIn("went over the limits", _stop_reason([level(1, False), level(2, True), level(3, True)]))

    def test_percentile_is_nearest_rank(self) -> None:
        """Nearest-rank percentiles, and 0.0 for no data."""
        values = list(range(1, 101))
        self.assertEqual(percentile(values, 95), 95)
        self.assertEqual(percentile(values, 50), 50)
        self.assertEqual(percentile([3, 1, 2], 100), 3)
        self.assertEqual(percentile([], 95), 0.0)

    def test_a_safety_refusal_propagates(self) -> None:
        """A refusal from the guard stops the run and reaches the caller."""
        import crowdtest.locust_user  # noqa: F401  (loads the module so it can be patched)

        refusal = SafetyRefusal("no way")
        with demo_server() as target, mock.patch("crowdtest.locust_user.check_url", side_effect=refusal):
            with self.assertRaises(SafetyRefusal):
                run_ramp(make_config(target, max_users=1), make_registry())

