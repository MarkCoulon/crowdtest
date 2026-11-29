"""The starter files written by init load and validate."""

import tempfile
import unittest
from pathlib import Path

from crowdtest import sequences, templates
from crowdtest.config import load


class TemplateTests(unittest.TestCase):
    """Check the starter text is usable as written."""

    def test_starters_load_and_validate(self) -> None:
        """The config loads and the sequences module validates against its entries."""
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "crowdtest.yaml").write_text(templates.CONFIG)
            (Path(folder) / "sequences.py").write_text(templates.SEQUENCES)
            config = load(Path(folder) / "crowdtest.yaml")
            registry = sequences.load_module(config.sequences)
            sequences.validate(registry, config.entries)
        self.assertEqual(config.entries["browse"], 80)
        self.assertIn("login", registry.names())

    def test_every_framework_starter_loads_and_validates(self) -> None:
        """Each framework preset gives a config and sequences file that load as written."""
        for framework in templates.PRESETS:
            with self.subTest(framework=framework), tempfile.TemporaryDirectory() as folder:
                for name, text in templates.render(framework).items():
                    (Path(folder) / name).write_text(text)
                config = load(Path(folder) / "crowdtest.yaml")
                registry = sequences.load_module(config.sequences)
                sequences.validate(registry, config.entries)
                self.assertEqual(sorted(registry.names()), ["browse", "login"])
                self.assertIn(str(templates.PRESETS[framework][0]), config.target)

    def test_config_has_four_live_lines(self) -> None:
        """A first-time user sees target, one entry, accounts and a short comment tail."""
        lines = templates.CONFIG.splitlines()
        live = [line for line in lines if line.strip() and not line.lstrip().startswith("#")]
        self.assertEqual(len(live), 3)
        tail = [line for line in lines[lines.index(live[-1]) + 1:] if line.startswith("#")]
        self.assertLessEqual(len(tail), 3)
        self.assertTrue(tail[-1].endswith("is in the README."))

    def test_starter_sequences_have_no_home(self) -> None:
        """Only login and browse are in the starter sequences."""
        self.assertNotIn('"home"', templates.SEQUENCES)
