"""Build the simulated user for an index, shared by the check pass and Locust."""

import random

from crowdtest.config import AccountsConfig
from crowdtest.steps import SimUser


def make_user(index: int, seed: int, accounts: AccountsConfig | None) -> SimUser:
    """Return simulated user number index; signup accounts get their username later from the signup sequence."""
    username = password = None
    if accounts is not None and accounts.pattern is not None:
        username = accounts.pattern.format(index=index)
        password = accounts.password
    return SimUser(index=index, username=username, password=password, rng=random.Random(seed + index))
