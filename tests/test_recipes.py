"""Every python block in docs/recipes.md must load and have valid sequence references."""

import re
import tempfile
import unittest
from pathlib import Path

from crowdtest.sequences import load_module, validate

RECIPES = Path(__file__).resolve().parent.parent / "docs" / "recipes.md"


class RecipeTests(unittest.TestCase):
    """The documented examples stay correct as the API changes."""

    def test_every_recipe_loads_and_validates(self) -> None:
        """Each code block is a complete sequences file."""
        blocks = re.findall(r"```python\n(.*?)```", RECIPES.read_text(encoding="utf-8"), re.S)
        self.assertGreaterEqual(len(blocks), 8)
        for index, code in enumerate(blocks):
            with self.subTest(recipe=index), tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "sequences.py"
                path.write_text(code, encoding="utf-8")
                registry = load_module(path)
                self.assertTrue(registry.names())
                validate(registry, registry.names())
