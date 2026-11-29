"""Tests for simulated user creation."""

import unittest

from crowdtest.accounts import make_user
from crowdtest.config import AccountsConfig


class AccountTests(unittest.TestCase):
    """Users come from the pattern or the signup sequence."""

    def test_pattern(self) -> None:
        """The pattern fills in the index, with format specs."""
        config = AccountsConfig(pattern="user{index:03d}@test.local", password="pw")
        user = make_user(3, 0, config)
        self.assertEqual((user.username, user.password, user.vars), ("user003@test.local", "pw", {}))

    def test_signup_or_none(self) -> None:
        """Signup and no accounts give no login yet."""
        for accounts in (AccountsConfig(signup="register"), None):
            user = make_user(0, 0, accounts)
            self.assertEqual((user.username, user.password), (None, None))

    def test_dice_are_seeded_by_seed_plus_index(self) -> None:
        """Same seed and index repeat; a different index differs."""
        def rolls(index: int) -> list[float]:
            """Draw five numbers from the user's rng."""
            user = make_user(index, 7, None)
            return [user.rng.random() for _ in range(5)]

        self.assertEqual(rolls(2), rolls(2))
        self.assertNotEqual(rolls(2), rolls(3))

