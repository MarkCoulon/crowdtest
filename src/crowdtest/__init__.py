"""crowdtest: play named sequences of HTTP steps as simulated users against a running web system."""

from importlib.metadata import PackageNotFoundError, version

from gevent import monkey

# Locust patches sockets and ssl with gevent; doing it first, before anything imports ssl, avoids a RecursionError.
monkey.patch_all()

from crowdtest.sequences import sequence  # noqa: E402
from crowdtest.steps import get, maybe, post, submit, use  # noqa: E402

try:
    __version__ = version("crowdtest")
except PackageNotFoundError:  # run from a source tree that was never installed
    __version__ = "unknown"

__all__ = ["__version__", "get", "maybe", "post", "sequence", "submit", "use"]
