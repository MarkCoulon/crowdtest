"""Logging setup: a quiet console, plus a debug log file per run."""

import logging
import sys
import time
from pathlib import Path

FORMAT = "%(asctime)s %(levelname)s %(message)s"
logger = logging.getLogger("crowdtest")
log_path: Path | None = None


def setup(verbose: int, out: Path, log_file: str | None = None) -> Path | None:
    """Console shows warnings (-v: info, -vv: debug); a debug file goes to log_file or <out>/logs/. Returns the file or None."""
    global log_path
    close()
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    console = logging.StreamHandler(sys.stderr)
    console.setLevel((logging.WARNING, logging.INFO, logging.DEBUG)[min(verbose, 2)])
    console.setFormatter(logging.Formatter(FORMAT, "%H:%M:%S"))
    logger.addHandler(console)
    try:
        log_path = Path(log_file) if log_file else Path(out) / "logs" / time.strftime("crowdtest-%Y%m%d-%H%M%S.log")
        log_path.parent.mkdir(parents=True, exist_ok=True)
        handler = logging.FileHandler(log_path, encoding="utf-8")
    except OSError as error:
        log_path = None
        logger.warning("cannot write a log file (%s); continuing without one", error)
        return None
    handler.setFormatter(logging.Formatter(FORMAT))
    logger.addHandler(handler)
    return log_path


def close() -> None:
    """Close and remove every handler so repeated runs in one process do not leak files."""
    global log_path
    for handler in list(logger.handlers):
        handler.close()
        logger.removeHandler(handler)
    log_path = None
