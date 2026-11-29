"""Register sequences, load a user's sequences.py, and check names before any traffic."""
# validate() is best-effort static; the runtime depth cap and the check pass are the real safety net.

import ast
import importlib.util
import inspect
import sys
import textwrap
import traceback
from collections.abc import Callable, Iterable
from pathlib import Path


class SequenceError(ValueError):
    """A sequence name is unknown, duplicated, not a literal, or part of a loop."""


class Registry:
    """The sequences of one sequences.py, by name."""

    def __init__(self) -> None:
        """Start empty."""
        self.functions: dict[str, Callable] = {}

    def sequence(self, name: str) -> Callable:
        """Decorator that registers a function under a name."""

        def register(function: Callable) -> Callable:
            """Store the function; a repeated name is an error naming both."""
            if name in self.functions:
                raise SequenceError(f"sequence {name!r} is defined twice: {_label(self.functions[name])} and {_label(function)}")
            self.functions[name] = function
            return function

        return register

    def get(self, name: str) -> Callable | None:
        """The function for a name, or None."""
        return self.functions.get(name)

    def names(self) -> list[str]:
        """All registered names, sorted."""
        return sorted(self.functions)


def crash_location(error: BaseException) -> str:
    """' (at sequences.py:42)' for the innermost frame outside crowdtest, so a crashed sequence points at your line."""
    package = Path(__file__).resolve().parent
    for frame in reversed(traceback.extract_tb(error.__traceback__)):
        if not Path(frame.filename).resolve().is_relative_to(package):
            return f" (at {Path(frame.filename).name}:{frame.lineno})"
    return ""


def _label(function: Callable) -> str:
    """Where a function lives, for error messages."""
    return f"{function.__module__}.{function.__qualname__}"


_default = Registry()


def sequence(name: str) -> Callable:
    """Register the decorated function as a sequence in the registry being loaded."""
    return _default.sequence(name)


def load_module(path: Path) -> Registry:
    """Import the user's sequences.py by path into a fresh registry and return it. Import errors propagate."""
    global _default
    path = Path(path).resolve()
    spec = importlib.util.spec_from_file_location("crowdtest_user_sequences", path)
    module = importlib.util.module_from_spec(spec)
    previous, _default = _default, Registry()
    sys.modules.pop(spec.name, None)
    sys.modules[spec.name] = module  # dataclasses with postponed annotations look the module up here
    sys.path.insert(0, str(path.parent))
    try:
        spec.loader.exec_module(module)
    except BaseException:
        _default = previous
        sys.modules.pop(spec.name, None)
        raise
    finally:
        sys.path.remove(str(path.parent))
    return _default


def _references(function: Callable) -> list[tuple[str, ast.expr]]:
    """The (call name, name argument) of every use(...) and maybe(...) call in a function's source."""
    try:
        tree = ast.parse(textwrap.dedent(inspect.getsource(function)))
    except (OSError, TypeError, SyntaxError):
        return []  # no source available: skip quietly
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name):
            callee = func.id
        elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == "crowdtest":
            callee = func.attr
        else:
            continue
        position = {"use": 0, "maybe": 1}.get(callee)
        if position is None:
            continue
        keyword = next((item.value for item in node.keywords if item.arg == "name"), None)
        if len(node.args) > position:
            found.append((callee, node.args[position]))
        elif keyword is not None:
            found.append((callee, keyword))
    return found


def _find_cycle(graph: dict[str, list[str]]) -> list[str] | None:
    """A cycle as a path like [a, b, a], or None."""
    done: set[str] = set()

    def visit(name: str, path: list[str]) -> list[str] | None:
        """Depth-first walk; reaching a name already on the path closes a cycle."""
        if name in path:
            return path[path.index(name):] + [name]
        if name in done:
            return None
        for target in graph.get(name, []):
            cycle = visit(target, path + [name])
            if cycle:
                return cycle
        done.add(name)
        return None

    for name in sorted(graph):
        cycle = visit(name, [])
        if cycle:
            return cycle
    return None


def validate(registry: Registry, entries: Iterable[str]) -> None:
    """Raise SequenceError if an entry or a use()/maybe() name is unknown, not a literal string, or loops."""
    known = registry.names()
    for entry in entries:
        if entry not in registry.functions:
            raise SequenceError(f"entry sequence {entry!r} does not exist; defined sequences: {known}")
    graph: dict[str, list[str]] = {}
    for name in known:
        graph[name] = []
        for callee, argument in _references(registry.functions[name]):
            if not (isinstance(argument, ast.Constant) and isinstance(argument.value, str)):
                raise SequenceError(f"sequence {name!r}: {callee}() names must be literal strings so they can be checked")
            if argument.value not in registry.functions:
                raise SequenceError(f"sequence {name!r}: {callee}({argument.value!r}) names a sequence that does not exist; defined sequences: {known}")
            graph[name].append(argument.value)
    cycle = _find_cycle(graph)
    if cycle:
        raise SequenceError(f"sequences loop: {' -> '.join(cycle)}")
