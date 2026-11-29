"""Everything that can be checked before the first request: config, sequences, safety, the baseline and tracing."""

import argparse
import dataclasses
import sys
from pathlib import Path
from urllib.parse import urlsplit

from crowdtest import compare, otel, safety, sequences
from crowdtest.config import Config, load
from crowdtest.sequences import SequenceError
from crowdtest.target import RunError, check_target


def resolve_baseline(value: str, out: Path) -> Path:
    """A value with a path separator or ending .json is a file; otherwise it is a label under out."""
    if "/" in value or "\\" in value or value.endswith(".json"):
        return Path(value)
    return out / value / "report.json"


def confirm_target(config: Config, i_know: bool) -> tuple[str, ...]:
    """config.allow, plus the target host when --i-know says this shared or private target is meant."""
    return (*config.allow, urlsplit(config.target).hostname or "") if i_know else config.allow


def otlp_warning(endpoint: str) -> str | None:
    """A sentence when the OTLP endpoint is not a local or private host, else None."""
    host = urlsplit(endpoint).hostname or ""
    if safety.is_local(host):
        return None
    return f"otlp_endpoint host '{host}' is not local or private: traces (paths, sequence names, simulated usernames) leave this machine."


def _load_baseline(args: argparse.Namespace) -> dict | None:
    """The report to compare against, or None; a missing file is only fine with --update-baseline (the first save)."""
    if args.update_baseline and not args.baseline:
        raise RunError("--update-baseline needs --baseline <file or label> to say where to save.")
    path = resolve_baseline(args.baseline, Path(args.out)) if args.baseline else None
    if path and path.is_file():
        try:
            return compare.load_baseline(path)
        except ValueError as error:
            raise RunError(str(error)) from None
    if path and not args.update_baseline:
        raise RunError(f"no baseline report at {path}; check --baseline or run that release first.")
    return None


def _check_tracing(config: Config) -> Config:
    """Refuse a missing tracing extra, and drop an unreachable OTLP endpoint with a warning so the run does not hang at the end."""
    try:
        otel.check_available(config)
    except otel.OtelMissing as error:
        raise RunError(str(error)) from None
    problem = otel.unreachable(config.otlp_endpoint) if config.otlp_endpoint else None
    if problem:
        print(f"Warning: {problem} Continuing without traces.", file=sys.stderr)
        return dataclasses.replace(config, otlp_endpoint=None)
    return config


def prepare(args: argparse.Namespace) -> tuple[Config, sequences.Registry, dict | None]:
    """Check everything that can be wrong before any traffic: config, sequences, safety, baseline, tracing."""
    safety.pin_connections()  # before any request, so the health check, TLS check and OTLP probe cannot resolve DNS again after validation
    config = load(Path(args.config))
    overrides = {name: value for name, value in (("seed", args.seed), ("fail_on", args.fail_on), ("wait_seconds", args.wait)) if value is not None}
    config = dataclasses.replace(config, allow=confirm_target(config, args.i_know), **overrides)
    if config.otlp_endpoint and (warning := otlp_warning(config.otlp_endpoint)):
        print(f"Warning: {warning}", file=sys.stderr)
    registry = sequences.load_module(config.sequences)
    sequences.validate(registry, config.entries)
    if config.accounts and config.accounts.signup and config.accounts.signup not in registry.functions:
        raise SequenceError(f"accounts.signup names {config.accounts.signup!r}, which is not a sequence in {config.sequences}")
    check_target(config)
    baseline = _load_baseline(args)
    return _check_tracing(config), registry, baseline
