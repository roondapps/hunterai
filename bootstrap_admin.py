"""One-time CLI bootstrap for the first HunterAI administrator.

Run with HUNTERAI_BOOTSTRAP_USERNAME and HUNTERAI_BOOTSTRAP_PASSWORD set.
The command refuses to run if any account already exists.
"""
import os
import sys

from database import initialize_database, get_connection
from rbac import RBACError, create_user


def main() -> int:
    username = os.getenv("HUNTERAI_BOOTSTRAP_USERNAME", "")
    password = os.getenv("HUNTERAI_BOOTSTRAP_PASSWORD", "")
    if not username or not password:
        print("Set HUNTERAI_BOOTSTRAP_USERNAME and HUNTERAI_BOOTSTRAP_PASSWORD.", file=sys.stderr)
        return 2
    initialize_database()
    with get_connection() as conn:
        count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if count:
        print("Bootstrap refused: user accounts already exist.", file=sys.stderr)
        return 3
    try:
        user = create_user(username, password, "admin", "bootstrap-cli")
    except RBACError as exc:
        print(f"Bootstrap failed: {exc}", file=sys.stderr)
        return 4
    print("Created initial administrator: {} (id={})".format(user["username"], user["id"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
