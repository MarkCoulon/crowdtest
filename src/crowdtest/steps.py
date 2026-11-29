"""The step functions a user writes sequences with: get, post, submit, use, maybe, and the turn runner."""
# expect= passes when the final status is in it, or the first response was and the final status is below 400; default 200-399.

import json as jsonlib
import random
import re
import time
from collections.abc import Callable
from contextlib import AbstractContextManager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from html.parser import HTMLParser
from typing import Any, Protocol
from urllib.parse import urlencode, urljoin, urlsplit

import requests

from crowdtest.forms import FormError, build_body, choose_form, parse_page
from crowdtest.safety import SafetyRefusal
from crowdtest.sequences import Registry

MAX_DEPTH = 10


@dataclass
class Response:
    """What came back after redirects were followed."""

    status: int
    text: str
    headers: dict[str, str]
    url: str
    first_status: int | None = None  # the status before any redirect was followed; None means the same as status

    def json(self) -> Any:
        """The body parsed as JSON."""
        return jsonlib.loads(self.text)

    def links(self, pattern: str | None = None) -> list[str]:
        """The href of every <a> tag in page order, without repeats and as written; pattern keeps those it matches."""
        found: list[str] = []

        class Anchors(HTMLParser):
            """Collect anchor hrefs."""

            def handle_starttag(self, tag: str, attrs: list) -> None:
                """Keep the href of an <a> tag."""
                href = dict(attrs).get("href")
                if tag == "a" and href and href not in found:
                    found.append(href)

        Anchors().feed(self.text)
        return [href for href in found if pattern is None or re.search(pattern, href)]


def body_text(raw: requests.Response) -> str:
    """The body as text, or empty for images and downloads: guessing a charset for a big binary body is slow and nothing reads it."""
    kind = raw.headers.get("Content-Type", "text/html").split(";")[0].strip().lower()
    return raw.text if kind.startswith("text/") or kind.endswith(("json", "xml")) or kind == "application/x-www-form-urlencoded" else ""


class Transport(Protocol):
    """Sends one request, follows redirects and returns the final response. Relative paths join to the target."""
    # Implementations must follow redirects themselves and call the safety guard on every hop.

    def send(self, method: str, path_or_url: str, *, name: str, data: dict | None = None,
             json: Any = None, headers: dict | None = None, expected: tuple = ()) -> Response:
        """Send a request; name is the stats name."""


@dataclass
class SimUser:
    """One simulated user. vars persists across turns; headers are sent with every request (put a token here)."""

    index: int
    username: str | None
    password: str | None
    rng: random.Random
    vars: dict = field(default_factory=dict)
    headers: dict = field(default_factory=dict)


class StepFailed(Exception):
    """A step got a response it did not expect; the message is the step's stats name."""


class TurnError(Exception):
    """The sequence code is wrong: unknown sequence, nesting too deep, bad form field."""


@dataclass
class Context:
    """The running turn, read by the step functions."""

    user: SimUser
    transport: Transport
    registry: Registry
    force_branches: bool = False
    depth: int = 0
    sequence_name: str = ""
    on_sequence: Callable[[str, float, bool], None] | None = None
    sequence_span: Callable[[str, str], AbstractContextManager] | None = None


@dataclass
class TurnResult:
    """How a turn ended."""

    ok: bool
    failed_step: str | None
    error: str | None


_current: ContextVar[Context] = ContextVar("crowdtest_context")


def _context() -> Context:
    """The running turn, or a TurnError when a step function is called outside one."""
    try:
        return _current.get()
    except LookupError:
        raise TurnError("steps can only run inside a sequence played by crowdtest") from None


def _stats_path(target: str) -> str:
    """The path for a stats name: no host, no query, digit-only segments become {id}."""
    path = urlsplit(target).path or "/"
    return re.sub(r"/\d+(?=/|$)", "/{id}", path)


def _normalise(expect: int | tuple | list | None) -> range | tuple | list:
    """The accepted statuses as one collection: an int becomes a 1-tuple, None the range 200-399."""
    if expect is None:
        return range(200, 400)
    return (expect,) if isinstance(expect, int) else expect


def _send(method: str, target: str, *, name: str | None, expect: int | tuple | list | None,
          data: dict | None = None, json: Any = None, headers: dict | None = None) -> Response:
    """Send, name and check one request (the transport guards every URL)."""
    ctx = _context()
    accepted = _normalise(expect)
    step_name = f"{ctx.sequence_name}: {method} {name or _stats_path(target)}"
    try:
        response = ctx.transport.send(method, target, name=step_name, data=data, json=json, headers={**ctx.user.headers, **(headers or {})} or None,
                                      expected=tuple(accepted) if expect is not None else ())
    except SafetyRefusal as refusal:
        raise type(refusal)(f"{refusal} (refused at step '{step_name}')") from refusal
    first = response.status if response.first_status is None else response.first_status
    if response.status not in accepted and not (first in accepted and response.status < 400):
        raise StepFailed(step_name)
    return response


def get(path: str, *, expect: int | tuple | list | None = None, name: str | None = None, headers: dict | None = None) -> Response:
    """GET a path; fails the turn unless the status is 200-399 (or `expect`)."""
    return _send("GET", path, name=name, expect=expect, headers=headers)


def post(path: str, data: dict | None = None, *, json: Any = None, expect: int | tuple | list | None = None,
         name: str | None = None, headers: dict | None = None) -> Response:
    """POST form data or JSON to a path."""
    return _send("POST", path, name=name, expect=expect, data=data, json=json, headers=headers)


def submit(path: str, set: dict | None = None, *, form: str | None = None,
           expect: int | tuple | list | None = None, name: str | None = None) -> Response:
    """GET the page at path, fill its form like a browser would with `set` on top, and send it."""
    overrides = set  # the public keyword is `set`; keep it from shadowing the builtin below
    page = _send("GET", path, name=name, expect=None)
    forms, token = parse_page(page.text)
    try:
        chosen = choose_form(forms, form)
        body = build_body(chosen, overrides)
    except FormError as error:
        raise TurnError(f"submit({path!r}): {error}") from None
    # The page URL is the final one after redirects, so an off-host page moves the action off-host too.
    target = urljoin(page.url or path, chosen.action)
    if chosen.method == "GET":
        return _send("GET", urlsplit(target)._replace(query=urlencode(body, doseq=True)).geturl(), name=name, expect=expect)
    headers = {"X-CSRF-Token": token} if token else None
    return _send("POST", target, name=name, expect=expect, data=body, headers=headers)


def _play(ctx: Context, name: str) -> None:
    """Run the named sequence with this context set for the step functions."""
    function = ctx.registry.get(name)
    if function is None:
        raise TurnError(f"no sequence named {name!r}; defined sequences: {ctx.registry.names()}")
    token = _current.set(ctx)
    started = time.perf_counter()
    ok = False
    reportable = True
    try:
        with ctx.sequence_span(name, ctx.user.username or f"user-{ctx.user.index}") if ctx.sequence_span else nullcontext():
            function(ctx.user)
        ok = True
    except BaseException as error:
        # GreenletExit and Ctrl-C mean the run was cut short, not that the sequence failed.
        reportable = isinstance(error, Exception)
        raise
    finally:
        _current.reset(token)
        if ctx.on_sequence and reportable:
            ctx.on_sequence(name, time.perf_counter() - started, ok)


def use(name: str) -> None:
    """Run another sequence inline, as the same user."""
    ctx = _context()
    if ctx.depth >= MAX_DEPTH:
        raise TurnError(f"sequence nesting deeper than {MAX_DEPTH}: check for a loop")
    _play(replace(ctx, depth=ctx.depth + 1, sequence_name=name), name)


def maybe(chance: float, name: str) -> None:
    """Run another sequence with this chance (0 < chance <= 1)."""
    if not 0 < chance <= 1:
        raise TurnError(f"maybe() chance must be a number above 0 and at most 1, got {chance!r}")
    ctx = _context()
    if ctx.force_branches or ctx.user.rng.random() < chance:
        use(name)


def run_turn(registry: Registry, name: str, user: SimUser, transport: Transport, *,
             force_branches: bool = False, on_sequence: Callable[[str, float, bool], None] | None = None,
             sequence_span: Callable[[str, str], AbstractContextManager] | None = None) -> TurnResult:
    """Play one entry sequence. A failed step or a TurnError ends the turn; any other exception propagates."""
    ctx = Context(user, transport, registry, force_branches, sequence_name=name, on_sequence=on_sequence,
                  sequence_span=sequence_span)
    try:
        _play(ctx, name)
    except StepFailed as failure:
        return TurnResult(False, str(failure), None)
    except TurnError as error:
        return TurnResult(False, None, str(error))
    return TurnResult(True, None, None)


def pick_entry(rng: random.Random, entries: dict[str, float]) -> str:
    """Weighted choice of an entry sequence; names are taken in sorted order so a seed repeats."""
    names = sorted(entries)
    return rng.choices(names, weights=[entries[entry] for entry in names])[0]
