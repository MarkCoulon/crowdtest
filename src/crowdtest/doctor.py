"""`crowdtest doctor`: check the setup one thing at a time, with a line for each."""

import dataclasses
from dataclasses import dataclass
from functools import partial
from pathlib import Path

import requests

from crowdtest import otel, safety, sequences
from crowdtest.accounts import make_user
from crowdtest.config import Config, load
from crowdtest.nplus1 import NPlusOne, SetupProblem
from crowdtest.steps import run_turn
from crowdtest.target import RunError, check_target, wait_for_target
from crowdtest.transport import HttpTransport


class DoctorSkip(Exception):
    """A doctor check that does not apply to this setup, so it is shown as skipped rather than failed."""


@dataclass
class _Setup:
    """What the first check loaded, for the checks after it."""

    config: Config | None = None
    registry: sequences.Registry | None = None


def _load_all(setup: _Setup, config_path: Path) -> None:
    """Load the config and sequences."""
    setup.config = load(config_path)
    setup.registry = sequences.load_module(setup.config.sequences)
    sequences.validate(setup.registry, setup.config.entries)


def _log_in(config: Config, registry: sequences.Registry | None) -> None:
    """Play the login sequence once as account 0, when accounts and a login sequence exist."""
    if registry is None:
        raise DoctorSkip("the sequences did not load")
    if not (config.accounts and config.accounts.pattern and "login" in registry.functions):
        raise DoctorSkip("needs accounts with a pattern and a sequence named login")
    http = HttpTransport(requests.Session(), config.target, partial(safety.check_url, allow=config.allow), verify=config.verify_tls, allow=config.allow)
    outcome = run_turn(registry, "login", make_user(0, config.seed, config.accounts), http)
    if not outcome.ok:
        raise RunError(f"login did not finish ({outcome.failed_step or outcome.error}); check the account and the login step")


def _database(config: Config) -> None:
    """Connect to the database and run the N+1 preflight."""
    if not config.database:
        raise DoctorSkip("no `database:` set, so the N+1 check is off")
    try:
        NPlusOne.ready(config.database).close()
    except SetupProblem as problem:
        raise RunError(str(problem)) from None


def _trace_endpoint(config: Config) -> None:
    """Probe the OTLP endpoint; skip when none is set."""
    if not config.otlp_endpoint:
        raise DoctorSkip("no `otlp_endpoint:` set, so traces are off")
    if problem := otel.unreachable(config.otlp_endpoint):
        raise RunError(problem)


def doctor_command(config_path: Path) -> int:
    """Print one line per setup check, with the fix when it fails; exit 1 if any failed."""
    safety.pin_connections()
    setup = _Setup()
    checks = [("config and sequences", lambda: _load_all(setup, config_path)),
              ("target resolves and is allowed", lambda: check_target(setup.config)),
              ("health path answers", lambda: wait_for_target(dataclasses.replace(setup.config, wait_seconds=3))),
              ("accounts can log in", lambda: _log_in(setup.config, setup.registry)),
              ("database ready for N+1", lambda: _database(setup.config)),
              ("OTLP endpoint reachable", lambda: _trace_endpoint(setup.config))]
    failed = 0
    for label, check in checks:
        try:
            check()
            print(f"[ ok ] {label}")
        except DoctorSkip as skip:
            print(f"[skip] {label}: {skip}")
        except Exception as error:
            print(f"[FAIL] {label}: {safety.hide_credentials(str(error))}")
            if setup.config is None:
                return 1
            failed += 1
    return 1 if failed else 0
