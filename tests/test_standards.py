"""The code standards ruff cannot check: docstrings on private functions and no single-letter names."""

import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILES = sorted([*(ROOT / "src").rglob("*.py"), *(ROOT / "tests").rglob("*.py")])
DEFINITIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


def single_letter_names(node: ast.AST) -> list[int]:
    """Line numbers of names, arguments and definitions that are one letter long (except `_`)."""
    lines = []
    for child in ast.walk(node):
        name = child.id if isinstance(child, ast.Name) else child.arg if isinstance(child, ast.arg) else getattr(child, "name", None)
        if isinstance(name, str) and len(name) == 1 and name != "_":
            lines.append(child.lineno)
    return lines


class StandardsTests(unittest.TestCase):
    """Every source and test file follows the house rules."""

    def test_every_module_class_and_function_has_a_docstring(self) -> None:
        """Private functions too: ruff's D rules only cover public ones."""
        missing = []
        for path in FILES:
            tree = ast.parse(path.read_text(encoding="utf-8"))
            if not ast.get_docstring(tree):
                missing.append(f"{path.relative_to(ROOT)} (module)")
            missing += [f"{path.relative_to(ROOT)}:{node.lineno} {node.name}" for node in ast.walk(tree)
                        if isinstance(node, DEFINITIONS) and not ast.get_docstring(node)]
        self.assertEqual(missing, [])

    def test_no_single_letter_names(self) -> None:
        """Use a word, not `x` or `e`."""
        found = [f"{path.relative_to(ROOT)}:{line}" for path in FILES for line in single_letter_names(ast.parse(path.read_text(encoding="utf-8")))]
        self.assertEqual(found, [])
