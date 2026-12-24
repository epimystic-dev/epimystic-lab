"""Nightly mail run."""

from app.users import fetch_user


def main(ids):
    for user_id in ids:
        print("mail", fetch_user(user_id)["email"])
