"""Waiting for the target: the safety checks on its address and the health poll."""

import sys
import time
from urllib.parse import urljoin, urlsplit

import requests

from crowdtest import logs, safety
from crowdtest.config import Config
from crowdtest.safety import NO_PROXIES, container_hint


class RunError(Exception):
    """A problem the user can fix; main() prints it and exits 3."""


def check_target(config: Config) -> None:
    """Run the safety checks on the target, retrying while its host name does not resolve yet (a compose service starting)."""
    deadline = time.monotonic() + config.wait_seconds
    waiting = False
    while True:
        try:
            safety.check_url(config.target, config.allow)
            safety.check_tls(config.target, config.verify_tls)
            return
        except safety.UnresolvedHost as error:
            if time.monotonic() >= deadline:
                raise
            logs.logger.info("host does not resolve yet: %s", error)
            if not waiting:
                print(f"{error} Waiting up to {config.wait_seconds} s in case the service is still starting.", file=sys.stderr)
                waiting = True
            time.sleep(1)


def wait_for_target(config: Config) -> None:
    """Poll the health URL once a second until it answers below 400, or raise RunError."""
    url = urljoin(config.target, config.health_path)
    safety.check_url(url, config.allow)
    deadline = time.monotonic() + config.wait_seconds
    last_error = ""
    while True:
        try:
            status = requests.get(url, timeout=3, verify=config.verify_tls, allow_redirects=False, proxies=NO_PROXIES).status_code
            logs.logger.debug("health check %s answered %s", urlsplit(url).path or "/", status)
            if status < 400:
                return
        except requests.RequestException as error:
            last_error = safety.hide_credentials(f" Last error: {error}")
            logs.logger.debug("health check failed: %s", safety.hide_credentials(str(error)))
        if time.monotonic() >= deadline:
            message = f"target did not answer at {safety.hide_credentials(url)} within {config.wait_seconds} s; is the app running and is `target` right?{last_error}"
            raise RunError(message + container_hint(url))
        time.sleep(1)
