"""Load and validate crowdtest.yaml."""

import ipaddress
import math
import os
import re
from collections.abc import Callable
from dataclasses import asdict, dataclass, fields, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from crowdtest import logs

# Deployment values and secrets come from the environment first, so they never need to sit in a committed crowdtest.yaml.
ENV_OVERRIDES = {"target": "CROWDTEST_TARGET", "database": "CROWDTEST_DATABASE", "otlp_endpoint": "CROWDTEST_OTLP_ENDPOINT"}
ENV_ACCOUNT_PASSWORD = "CROWDTEST_ACCOUNT_PASSWORD"


class ConfigError(ValueError):
    """Raised when crowdtest.yaml is missing or wrong."""


@dataclass(frozen=True)
class AccountsConfig:
    """How simulated users get a login: a pattern plus shared password, or a signup sequence."""

    pattern: str | None = None
    password: str | None = None
    signup: str | None = None


@dataclass(frozen=True)
class Config:
    """Everything crowdtest.yaml can say."""

    target: str
    entries: dict[str, float]
    allow: tuple[str, ...] = ()
    sequences: str = "sequences.py"
    accounts: AccountsConfig | None = None
    max_users: int = 200
    p95_ms: int = 1000
    fail_percent: float = 1.0
    spawn_rate: float = 5.0
    think_min: float = 1.0
    think_max: float = 3.0
    health_path: str = "/"
    wait_seconds: int = 60
    verify_tls: bool = True
    database: str | None = None
    repeat_limit: int = 5
    otlp_endpoint: str | None = None
    trace_sample: float | None = None
    ignore: tuple[str, ...] = ()
    fail_on: str = "high"
    seed: int = 0

    def redacted(self) -> dict:
        """Return the config as a plain dict with passwords hidden (accounts, and any in target, database or otlp_endpoint)."""
        data = asdict(self)
        for key in ("target", "database", "otlp_endpoint"):
            if data[key]:
                data[key] = _hide_dsn_password(data[key])
        data["sequences"] = Path(data["sequences"]).name  # not the absolute path, which would carry your username into a shared report
        if data["accounts"] and data["accounts"]["password"]:
            data["accounts"]["password"] = "***"
        return data


def _hide_dsn_password(dsn: str) -> str:
    """Hide the password in a URL-style or keyword-style database DSN."""
    if "://" in dsn:
        scheme, rest = dsn.split("://", 1)
        authority, slash, tail = rest.partition("/")
        at = authority.rfind("@")  # rfind: the password itself may contain @
        user, colon, _ = authority[:at].partition(":")
        if at != -1 and colon:
            dsn = f"{scheme}://{user}:***{authority[at:]}{slash}{tail}"
    return re.sub(r"(?i)(password\s*=\s*)('(?:[^'\\]|\\.)*'|\S+)", r"\1***", dsn)


def _bare_host(text: str) -> bool:
    """True for a host name or IP address with no scheme, port, path or credentials."""
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return bool(text) and not any(char in text for char in ":/@?# \t")


def _accounts(raw: object) -> AccountsConfig | None:
    """Build and validate the accounts section."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ConfigError("'accounts' must be a mapping with pattern and password, or signup.")
    valid = [field.name for field in fields(AccountsConfig)]
    for key in raw:
        if key not in valid:
            raise ConfigError(f"Unknown key 'accounts.{key}'. Valid keys: {', '.join(valid)}.")
    for key, value in raw.items():
        if not isinstance(value, str) or not value:
            raise ConfigError(f"'accounts.{key}' must be text. Remove the line if you do not need it.")
    accounts = AccountsConfig(**raw)
    if accounts.signup:
        if accounts.pattern or accounts.password:
            raise ConfigError("'accounts' can use pattern and password, or signup, not both. Remove one of them.")
        return accounts
    if not (accounts.pattern and accounts.password):
        raise ConfigError("'accounts' needs both pattern and password (e.g. pattern: user{index}@test.local), or signup.")
    try:
        first, second = accounts.pattern.format(index=0), accounts.pattern.format(index=1)
    except (KeyError, IndexError, ValueError) as error:
        raise ConfigError(
            f"'accounts.pattern' is not valid ({error!r}). Only {{index}} may be used; {{index:03d}} is fine."
        ) from error
    if first == second:
        raise ConfigError("'accounts.pattern' must contain {index} so each simulated user gets a different login.")
    return accounts


def _is_number(value: object) -> bool:
    """True for a finite int or float that is not a bool."""
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _is_text_list(value: object) -> bool:
    """True for a tuple of text values (a YAML list is turned into a tuple before the checks)."""
    return isinstance(value, tuple) and all(isinstance(item, str) for item in value)


def _entries_ok(value: object) -> bool:
    """True for a mapping of sequence names (text) to weights above 0."""
    return isinstance(value, dict) and all(isinstance(name, str) and _is_number(weight) and weight > 0 for name, weight in value.items())


def _target_path_ok(target: str) -> bool:
    """True when the target is only scheme, host and port (a malformed one is left for the safety check to refuse)."""
    try:
        return urlsplit(target).path in ("", "/")
    except ValueError:
        return True


def _number_rule(key: str, minimum: float, whole: bool) -> tuple[str, Callable[[Any], bool], str]:
    """A rule row saying key is a number (a whole number when whole) of at least minimum."""
    def ok(value: Any) -> bool:
        """True for a number at or above the minimum, whole when required."""
        return _is_number(value) and value >= minimum and (isinstance(value, int) or not whole)

    return key, ok, f"{'a whole number' if whole else 'a number'} of at least {minimum}"


# (field, check, what the value must be). Run in order, so a row can rely on the rows above it; unset optional fields (None) are skipped.
RULES: tuple[tuple[str, Callable[[Any], bool], str], ...] = (
    ("target", lambda value: isinstance(value, str), "text"),
    ("target", _target_path_ok, "only the host and port, such as http://localhost:8000 (put the path in your sequence paths instead)"),
    ("sequences", lambda value: isinstance(value, str), "text"),
    ("health_path", lambda value: isinstance(value, str), "text"),
    ("database", lambda value: isinstance(value, str), "text"),
    ("otlp_endpoint", lambda value: isinstance(value, str), "text"),
    ("verify_tls", lambda value: isinstance(value, bool), "true or false"),
    ("allow", _is_text_list, "a list of text values (write it as a list, e.g. allow: [a, b])"),
    ("allow", lambda hosts: all(_bare_host(host) for host in hosts), "bare host names such as db.internal (no scheme, port or path)"),
    ("ignore", _is_text_list, "a list of text values (write it as a list, e.g. ignore: [a, b])"),
    ("entries", _entries_ok, "a mapping of sequence names (text) to weights above 0, e.g. browse: 3"),
    ("seed", lambda value: isinstance(value, int) and not isinstance(value, bool), "a whole number"),
    _number_rule("max_users", 1, whole=True), _number_rule("p95_ms", 1, whole=True),
    _number_rule("wait_seconds", 0, whole=True), _number_rule("repeat_limit", 1, whole=True),
    _number_rule("fail_percent", 0, whole=False), _number_rule("spawn_rate", 0.001, whole=False),
    _number_rule("think_min", 0, whole=False), _number_rule("think_max", 0, whole=False),
    ("trace_sample", lambda value: _is_number(value) and 0 < value <= 1, "above 0 and at most 1"),
    ("fail_on", lambda value: value in ("high", "medium", "low", "never"), "one of high, medium, low, never"),
)


def _read(path: Path) -> dict:
    """Read the YAML file into a mapping, or raise ConfigError."""
    if not path.is_file():
        raise ConfigError(f"No config file at {path}. Run 'crowdtest init' to create one.")
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as error:
        raise ConfigError(f"{path} is not valid YAML: {error}") from error
    if not isinstance(data, dict):
        raise ConfigError(f"{path} must be a mapping of settings. Run 'crowdtest init' for an example.")
    return data


def _apply_environment(data: dict) -> None:
    """Let the environment override deployment values and the shared account password, and trim the target."""
    for key, variable in ENV_OVERRIDES.items():
        if os.environ.get(variable):
            data[key] = os.environ[variable]
    accounts_raw = data.get("accounts")
    if os.environ.get(ENV_ACCOUNT_PASSWORD):
        if isinstance(accounts_raw, dict) and "signup" not in accounts_raw:
            accounts_raw["password"] = os.environ[ENV_ACCOUNT_PASSWORD]
        else:
            logs.logger.warning("%s is set but ignored: it needs an `accounts:` section with pattern, not signup.", ENV_ACCOUNT_PASSWORD)
    if isinstance(data.get("target"), str):
        data["target"] = data["target"].strip()


def _check_keys(data: dict, path: Path) -> None:
    """Reject unknown keys, empty values and a missing target or entries."""
    valid = [field.name for field in fields(Config)]
    for key in data:
        if key not in valid:
            raise ConfigError(f"Unknown key '{key}' in {path}. Valid keys: {', '.join(valid)}.")
    for key, value in data.items():
        if value is None or value == "":
            raise ConfigError(f"'{key}' is empty. Remove the line to use the default.")
    for key in ("target", "entries"):
        if not data.get(key):
            raise ConfigError(f"'{key}' is required in {path}.")


def _validate(config: Config) -> None:
    """Run every rule against the built config, so defaults are checked the same way as values from the file."""
    for key, check, wanted in RULES:
        value = getattr(config, key)
        if value is not None and not check(value):
            raise ConfigError(f"'{key}' must be {wanted}, got {value!r}.")
    if config.think_min > config.think_max:
        raise ConfigError(f"'think_min' must not be bigger than 'think_max' (got {config.think_min} and {config.think_max}). Swap them or lower think_min.")


def load(path: Path) -> Config:
    """Read, validate and return the config file, resolving the sequences path next to it."""
    path = Path(path)
    data = _read(path)
    _apply_environment(data)
    _check_keys(data, path)
    lists = {key: tuple(data[key]) if isinstance(data.get(key), list) else data.get(key, ()) for key in ("allow", "ignore")}
    config = Config(**{**data, **lists, "accounts": None})
    if "think_min" not in data and _is_number(config.think_max) and config.think_max >= 0:
        config = replace(config, think_min=min(config.think_min, config.think_max))
    _validate(config)
    return replace(config, accounts=_accounts(data.get("accounts")), sequences=str((path.parent / config.sequences).resolve()))
