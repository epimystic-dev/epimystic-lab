"""Nightly mail run."""

from app.users import get_user


def main(ids):
    for user_id in ids:
        print("mail", get_user(user_id)["email"])
