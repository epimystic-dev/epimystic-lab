"""User lookup."""

import newhttp

BASE = "https://users.internal/api/"


def fetch_user(user_id, timeout=10):
    """Return one user record."""
    return newhttp.get(BASE + str(user_id), timeout=timeout).json()
