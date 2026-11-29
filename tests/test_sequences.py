"""Tests for the sequence registry, module loading and static validation."""

import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

from crowdtest.sequences import Registry, SequenceError, load_module, validate


def make_registry(source: str) -> Registry:
    """Load sequences from source text written to a temporary file (kept alive so validate can read the source)."""
    folder = tempfile.TemporaryDirectory()
    KEEP.append(folder)
    path = Path(folder.name) / "sequences.py"
    path.write_text("from crowdtest.sequences import sequence\nfrom crowdtest.steps import use, maybe\n" + textwrap.dedent(source))
    return load_module(path)

KEEP: list = []


class SequencesTest(unittest.TestCase):
    """Registry, loader and validate."""

    def test_register_and_duplicate(self) -> None:
        """A name registers once; a repeat names both functions."""
        registry = Registry()

        @registry.sequence("a")
        def first(user) -> None:
            """First."""

        self.assertIs(registry.get("a"), first)
        with self.assertRaisesRegex(SequenceError, "defined twice.*first.*second"):
            @registry.sequence("a")
            def second(user) -> None:
                """Second."""

    def test_load_module_gives_fresh_registries(self) -> None:
        """Loading the same file twice does not report duplicates."""
        source = '@sequence("a")\ndef a(user):\n    """A."""\n'
        self.assertEqual(make_registry(source).names(), ["a"])
        self.assertEqual(make_registry(source).names(), ["a"])

    def test_valid_registry_passes(self) -> None:
        """Literal names that exist and no loop are fine."""
        registry = make_registry('''
            @sequence("a")
            def a(user):
                """A."""
                use("b")
                maybe(0.5, "b")

            @sequence("b")
            def b(user):
                """B."""
            ''')
        validate(registry, ["a"])

    def test_unknown_entry(self) -> None:
        """An entry that is not defined is named with the defined ones."""
        registry = make_registry('@sequence("a")\ndef a(user):\n    """A."""\n')
        with self.assertRaisesRegex(SequenceError, "'nope'.*\\['a'\\]"):
            validate(registry, ["nope"])

    def test_unknown_use_name(self) -> None:
        """use() of a missing sequence is an error."""
        registry = make_registry('@sequence("a")\ndef a(user):\n    """A."""\n    use("ghost")\n')
        with self.assertRaisesRegex(SequenceError, "use\\('ghost'\\)"):
            validate(registry, ["a"])

    def test_non_literal_name(self) -> None:
        """A computed name cannot be checked, so it is refused."""
        registry = make_registry('@sequence("a")\ndef a(user):\n    """A."""\n    maybe(0.5, "x" + "y")\n')
        with self.assertRaisesRegex(SequenceError, "literal strings"):
            validate(registry, ["a"])

    def test_dataclass_with_postponed_annotations_loads(self) -> None:
        """The module is in sys.modules while it runs, so dataclasses work; a failed import leaves nothing behind."""
        folder = tempfile.TemporaryDirectory()
        KEEP.append(folder)
        path = Path(folder.name) / "sequences.py"
        path.write_text("from __future__ import annotations\nfrom dataclasses import dataclass\n\n@dataclass\nclass Point:\n    x: int\n")
        load_module(path)
        with self.assertRaises(ZeroDivisionError):
            make_registry("1 / 0\n")
        self.assertNotIn("crowdtest_user_sequences", sys.modules)

    def test_keyword_and_crowdtest_attribute_calls_are_checked(self) -> None:
        """use(name=...) and crowdtest.use(...) are validated; other objects' .use() methods are not."""
        source = '@sequence("a")\ndef a(user):\n    """A."""\n    %s\n'
        for call in ('use(name="ghost")', 'maybe(chance=0.3, name="ghost")', 'crowdtest.use("ghost")'):
            with self.assertRaisesRegex(SequenceError, "ghost"):
                validate(make_registry("import crowdtest\n" + source % call), ["a"])
        validate(make_registry(source % 'tool.use("ghost")'), ["a"])

    def test_cycle_path(self) -> None:
        """A loop is reported as a path."""
        registry = make_registry('''
            @sequence("a")
            def a(user):
                """A."""
                use("b")

            @sequence("b")
            def b(user):
                """B."""
                use("a")
            ''')
        with self.assertRaisesRegex(SequenceError, "a -> b -> a"):
            validate(registry, ["a"])

