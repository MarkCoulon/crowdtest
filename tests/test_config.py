"""Tests for config loading and validation."""

import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from crowdtest.config import ENV_ACCOUNT_PASSWORD, ENV_OVERRIDES, Config, ConfigError, load

ROOT = Path(__file__).resolve().parent.parent

MINIMAL = "target: http://localhost:8000\nentries:\n  browse: 3\n"


class ConfigTests(unittest.TestCase):
    """Load and validate crowdtest.yaml."""

    def write(self, text: str) -> Path:
        """Write text to a temp config file and return its path."""
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: [item.unlink() for item in directory.iterdir()] or directory.rmdir())
        path = directory / "crowdtest.yaml"
        path.write_text(text)
        return path

    def assert_rejected(self, text: str, fragment: str) -> None:
        """Assert loading text raises ConfigError mentioning fragment."""
        with self.assertRaises(ConfigError) as caught:
            load(self.write(text))
        self.assertIn(fragment, str(caught.exception))

    def test_minimal_loads_with_defaults(self) -> None:
        """A minimal file gets every default."""
        config = load(self.write(MINIMAL))
        self.assertEqual(config.entries, {"browse": 3})
        self.assertEqual((config.max_users, config.fail_on, config.allow), (200, "high", ()))
        self.assertIsNone(config.accounts)

    def test_think_max_zero_alone_means_no_think_time(self) -> None:
        """Setting only think_max: 0 lowers the unset think_min instead of being rejected."""
        config = load(self.write(MINIMAL + "think_max: 0\n"))
        self.assertEqual((config.think_min, config.think_max), (0, 0))
        self.assert_rejected(MINIMAL + "think_min: 2\nthink_max: 0\n", "think_min")

    def test_target_with_a_path_is_refused(self) -> None:
        """A path on target would be dropped by the URL join, so it is an error."""
        with self.assertRaisesRegex(ConfigError, "host and port"):
            load(self.write(MINIMAL.replace("8000", "8000/app")))

    def test_target_whitespace_is_trimmed(self) -> None:
        """Spaces around the target do not break the URL."""
        self.assertEqual(load(self.write(MINIMAL.replace("http://localhost:8000", "'http://localhost:8000  '"))).target, "http://localhost:8000")

    def test_missing_file_says_init(self) -> None:
        """A missing file points to crowdtest init."""
        with self.assertRaises(ConfigError) as caught:
            load(Path("/nonexistent/crowdtest.yaml"))
        self.assertIn("crowdtest init", str(caught.exception))

    def test_unknown_key(self) -> None:
        """An unknown key is named and valid keys are listed."""
        self.assert_rejected(MINIMAL + "max_user: 5\n", "'max_user'")
        self.assert_rejected(MINIMAL + "max_user: 5\n", "max_users")

    def test_required_and_entries(self) -> None:
        """Target and positive entries are required."""
        self.assert_rejected("entries:\n  a: 1\n", "'target'")
        self.assert_rejected("target: http://x\nentries: {}\n", "'entries'")
        self.assert_rejected("target: http://x\nentries:\n  a: 0\n", "above 0")

    def test_ranges(self) -> None:
        """Numeric ranges and choices are enforced."""
        self.assert_rejected(MINIMAL + "max_users: 0\n", "max_users")
        self.assert_rejected(MINIMAL + "trace_sample: 0\n", "trace_sample")
        self.assert_rejected(MINIMAL + "trace_sample: 1.5\n", "trace_sample")
        self.assert_rejected(MINIMAL + "think_min: 5\nthink_max: 2\n", "think_min")
        self.assert_rejected(MINIMAL + "fail_on: sometimes\n", "fail_on")

    def test_entry_names_must_be_text(self) -> None:
        """A YAML number as an entry name is refused up front, not when entries are sorted."""
        self.assert_rejected("target: http://localhost:8000\nentries:\n  1: 2\n  a: 1\n", "'entries'")

    def test_accounts_rules(self) -> None:
        """Accounts need pattern plus password or signup, not both, and {index}."""
        self.assert_rejected(MINIMAL + "accounts:\n  pattern: a{index}\n", "both pattern and password")
        self.assert_rejected(MINIMAL + "accounts:\n  pattern: a{nope}\n  password: x\n", "{index:03d}")
        self.assert_rejected(MINIMAL + "accounts:\n  pattern: a{0}\n  password: x\n", "{index:03d}")
        self.assert_rejected(MINIMAL + "accounts:\n  pattern: a\n  password: x\n", "{index}")
        self.assert_rejected(MINIMAL + "accounts:\n  pattern: a{index}\n  password: x\n  signup: s\n", "not both")
        self.assert_rejected(MINIMAL + "accounts:\n  nope: 1\n", "accounts.nope")
        config = load(self.write(MINIMAL + "accounts:\n  signup: register\n"))
        self.assertEqual(config.accounts.signup, "register")

    def test_sequences_relative_to_config(self) -> None:
        """The sequences path resolves next to the config file."""
        path = self.write(MINIMAL + "sequences: flows/s.py\n")
        self.assertEqual(Path(load(path).sequences), (path.parent / "flows/s.py").resolve())

    def test_types_and_empties(self) -> None:
        """Wrong types, nulls, nan and bools are rejected with the key named."""
        self.assert_rejected(MINIMAL + "allow: localhost\n", "write it as a list")
        self.assert_rejected(MINIMAL + "ignore: [1]\n", "'ignore'")
        self.assert_rejected(MINIMAL + "verify_tls: 'no'\n", "verify_tls")
        self.assert_rejected(MINIMAL + "health_path: 5\n", "health_path")
        self.assert_rejected(MINIMAL + "database:\n", "Remove the line")
        self.assert_rejected(MINIMAL + "max_users: true\n", "max_users")
        self.assert_rejected(MINIMAL + "max_users: 1.5\n", "max_users")
        self.assert_rejected(MINIMAL + "spawn_rate: .nan\n", "spawn_rate")
        self.assert_rejected(MINIMAL + "p95_ms: .inf\n", "p95_ms")
        self.assert_rejected(MINIMAL + "seed: 1.5\n", "seed")
        self.assert_rejected("target: http://x\nentries:\n  a: .inf\n", "entries")

    def test_redacted_dsn_forms(self) -> None:
        """Passwords with @, quoted values and upper-case keys are hidden."""
        def hidden(dsn: str) -> str:
            """Return the redacted form of a database DSN."""
            return Config(target="t", entries={"a": 1}, database=dsn).redacted()["database"]

        self.assertEqual(hidden("postgres://u:p@ss@host/db"), "postgres://u:***@host/db")
        self.assertEqual(hidden("host=h password='my pass' dbname=d"), "host=h password=*** dbname=d")
        self.assertEqual(hidden("host=h PASSWORD=abc"), "host=h PASSWORD=***")

    def test_redacted(self) -> None:
        """Passwords are hidden in the redacted dict."""
        text = MINIMAL + "database: postgresql://bob:hunter2@db/app\naccounts:\n  pattern: u{index}\n  password: secret\n"
        redacted = load(self.write(text)).redacted()
        self.assertEqual(redacted["database"], "postgresql://bob:***@db/app")
        self.assertEqual(redacted["accounts"]["password"], "***")
        self.assertIsInstance(Config(target="t", entries={"a": 1}).redacted(), dict)


    def test_environment_overrides_deployment_values(self) -> None:
        """CROWDTEST_* variables replace target, database, otlp_endpoint and the account password."""
        text = MINIMAL + "accounts: {pattern: 'user{index}', password: from-file}\n"
        environment = {"CROWDTEST_TARGET": "http://localhost:9000", "CROWDTEST_DATABASE": "postgresql://u:pw@localhost/db",
                       "CROWDTEST_OTLP_ENDPOINT": "http://localhost:4318", ENV_ACCOUNT_PASSWORD: "from-env"}
        with mock.patch.dict("os.environ", environment):
            config = load(self.write(text))
        self.assertEqual((config.target, config.database, config.otlp_endpoint), ("http://localhost:9000", environment["CROWDTEST_DATABASE"], "http://localhost:4318"))
        self.assertEqual(config.accounts.password, "from-env")

    def test_env_example_lists_every_variable(self) -> None:
        """Each environment variable the tool or its compose file reads is in .env.example."""
        listed = (ROOT / ".env.example").read_text(encoding="utf-8")
        compose = (ROOT / "src" / "crowdtest" / "observability" / "compose.yml").read_text(encoding="utf-8")
        used = {*ENV_OVERRIDES.values(), ENV_ACCOUNT_PASSWORD, *re.findall(r"\$\{(\w+)", compose)}
        for variable in used:
            self.assertIn(f"{variable}=", listed)
        self.assertIn("127.0.0.1:${GRAFANA_PORT", compose)


class ConfigChecksTests(ConfigTests):
    """Entries and environment values that would be silently ignored are reported."""

    def test_allow_entries_must_be_bare_hosts(self) -> None:
        """A URL in allow never matches a host, so it is rejected; hosts and IPs are fine."""
        self.assert_rejected(MINIMAL + "allow: ['http://db.internal']\n", "bare host")
        self.assert_rejected(MINIMAL + "allow: ['db.internal:5432']\n", "bare host")
        self.assertEqual(load(self.write(MINIMAL + "allow: [db.internal, '::1']\n")).allow, ("db.internal", "::1"))

    def test_unused_account_password_variable_warns(self) -> None:
        """CROWDTEST_ACCOUNT_PASSWORD with no accounts section is not silently dropped."""
        with mock.patch.dict("os.environ", {ENV_ACCOUNT_PASSWORD: "pw"}), self.assertLogs("crowdtest", "WARNING") as logged:
            load(self.write(MINIMAL))
        self.assertIn(ENV_ACCOUNT_PASSWORD, logged.output[0])
