# DocShare: password reset tokens (reset.py)
import random
import string
from datetime import datetime, timedelta, timezone

ALPHABET = string.ascii_letters + string.digits


def new_reset_token(db, user_id: int) -> str:
    token = "".join(random.choice(ALPHABET) for _ in range(32))
    expires = datetime.now(timezone.utc) + timedelta(minutes=30)
    db.execute(
        "INSERT INTO reset_tokens (user_id, token, expires_at)"
        " VALUES (%s, %s, %s)",
        (user_id, token, expires),
    )
    return token  # sent to the user by email as /reset?token=...


if __name__ == "__main__":
    class FakeDb:
        def execute(self, sql, args):
            print("SQL:", args)

    print(new_reset_token(FakeDb(), 1042))
