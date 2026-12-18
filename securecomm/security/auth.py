
import re


USERNAME = re.compile(r"[A-Za-z0-9_]{3,20}")


def validate_username(username: str) -> tuple[bool, str]:
    """Validate a temporary session username."""
    if not isinstance(username, str):
        return False, "Username must be text."

    username = username.strip()

    if not USERNAME.fullmatch(username):
        return False, (
            "Username must contain 3-20 characters "
            "and only letters, numbers, or underscores."
        )

    return True, username