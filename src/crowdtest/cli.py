"""The `crowdtest` command line: the argument parser, and the dispatch to each command."""

import argparse
import signal
import sys
import threading
import traceback
from pathlib import Path

import greenlet

# Importing crowdtest modules first runs the package __init__, which patches gevent before requests/ssl load.
from crowdtest import __version__, logs, templates
from crowdtest.config import ConfigError
from crowdtest.demo import demo_command
from crowdtest.doctor import doctor_command
from crowdtest.grafana import grafana_command
from crowdtest.init import init_command
from crowdtest.runner import run_command
from crowdtest.safety import SafetyRefusal
from crowdtest.sequences import SequenceError
from crowdtest.target import RunError

EPILOG = """\
quick start:
  crowdtest demo     run a tiny demo app to try crowdtest on (no app of your own needed)
  crowdtest init     write crowdtest.yaml and sequences.py
  crowdtest run      check, then load test; read crowdtest-results/latest/report.md

exit codes: 0 ok, 1 findings at or above fail_on, a regression against --baseline, or a ramp that
            never held the limits (--ignore-load turns the ramp part off), 2 target refused by the safety check,
            3 setup problem (the message says what), 130 stopped with Ctrl-C (partial report)"""


class _Parser(argparse.ArgumentParser):
    """argparse exits 2 on a usage error, but 2 means "refused to send" here, so a usage error exits 3 like other fixable problems."""

    def error(self, message: str) -> None:
        """Print the usage and the problem, then exit 3."""
        self.print_usage(sys.stderr)
        self.exit(3, f"{self.prog}: error: {message}\n")


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser for every command."""
    parser = _Parser(prog="crowdtest", description="Check a running web app for load capacity, N+1 queries and passive security issues.",
                     epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version", version=f"crowdtest {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init", help="write a starter crowdtest.yaml and sequences.py")
    init.add_argument("--dir", default=".", help="directory to write into (default: .)")
    init.add_argument("--framework", choices=sorted(templates.PRESETS), help="start from that framework's usual login and port")
    for name, text in (("check", "security and N+1 check pass only"), ("load", "load ramp only"),
                       ("run", "check pass, then load ramp")):
        run = commands.add_parser(name, help=text)
        run.add_argument("-c", "--config", default="crowdtest.yaml", help="config file (default: crowdtest.yaml)")
        run.add_argument("--label", default="latest", help="results go to <out>/<label>/ (default: latest)")
        run.add_argument("--baseline", help="an earlier report.json, or a label under --out, to compare against; exit 1 on a regression")
        run.add_argument("--update-baseline", action="store_true", help="after the run, save its report.json as the --baseline (no regression exit)")
        run.add_argument("--ignore-load", action="store_true", help="do not exit 1 when the ramp never held the limits")
        run.add_argument("--out", default="crowdtest-results", help="folder for results (default: crowdtest-results)")
        run.add_argument("--quick", action="store_true", help="shorter ramp levels, fewer of them")
        run.add_argument("--seed", type=int, help="override seed from the config")
        run.add_argument("--fail-on", choices=["high", "medium", "low", "never"], help="override fail_on from the config")
        run.add_argument("--wait", type=int, help="seconds to wait for the target to answer (default: wait_seconds from the config)")
        run.add_argument("-v", "--verbose", action="count", default=0, help="show progress on stderr (-v) or every request (-vv)")
        run.add_argument("--log-file", help="write the debug log here instead of <out>/logs/ ")
        run.add_argument("--i-know", action="store_true", help="allow a target on a shared private network (not loopback or docker); only if it is a test system")
        run.add_argument("--debug", action="store_true", help="show the full traceback on errors")
    doctor = commands.add_parser("doctor", help="check the setup, one line per thing to fix")
    doctor.add_argument("-c", "--config", default="crowdtest.yaml", help="config file (default: crowdtest.yaml)")
    commands.add_parser("demo", help="run a tiny demo web app to try crowdtest on")
    grafana = commands.add_parser("grafana", help="start or stop the local Grafana stack")
    grafana.add_argument("action", choices=["up", "down"])
    return parser


MAIN_GREENLET = greenlet.getcurrent()


def _raise_interrupt(signum: int, frame: object) -> None:
    """Turn SIGTERM into Ctrl-C in the main greenlet, so a stopped run still writes its partial report and prints no traceback."""
    if greenlet.getcurrent() is MAIN_GREENLET:
        raise KeyboardInterrupt
    MAIN_GREENLET.throw(KeyboardInterrupt)


def main(argv: list[str] | None = None) -> int:
    """Run the command line and return its exit code."""
    args = build_parser().parse_args(argv)
    previous = None
    runs = args.command in ("check", "load", "run")
    if runs:
        logs.setup(args.verbose, Path(args.out), args.log_file)
    if runs and threading.current_thread() is threading.main_thread():
        previous = signal.signal(signal.SIGTERM, _raise_interrupt)  # docker stop then writes the partial report
    try:
        if args.command == "init":
            return init_command(Path(args.dir), args.framework)
        if args.command == "doctor":
            return doctor_command(Path(args.config))
        if args.command == "demo":
            return demo_command()
        if args.command == "grafana":
            return grafana_command(args.action)
        return run_command(args)
    except SafetyRefusal as error:  # before ValueError: it is one
        print(f"{error}\nThe run stopped; no further requests were sent.", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130
    except (ConfigError, SequenceError, RunError, OSError) as error:
        print(f"Error: {error}", file=sys.stderr)
        if getattr(args, "debug", False):
            traceback.print_exc()
        return 3
    except Exception as error:
        logs.logger.exception("unexpected error")
        where = f" The full traceback is in {logs.log_path}." if logs.log_path else ""
        print(f"Unexpected error: {error!r}. This is probably a bug in crowdtest or in your sequences.{where} Re-run with --debug to see it here.", file=sys.stderr)
        if getattr(args, "debug", False):
            traceback.print_exc()
        return 3
    finally:
        if previous is not None:
            signal.signal(signal.SIGTERM, previous)
        logs.close()

