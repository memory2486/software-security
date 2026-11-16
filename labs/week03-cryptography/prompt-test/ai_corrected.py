from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

ph = PasswordHasher()  # argon2id by default, with a per-password random salt

def store_password(pw: str) -> str:
    return ph.hash(pw)

def verify_password(stored: str, pw: str) -> bool:
    try:
        return ph.verify(stored, pw)
    except VerifyMismatchError:
        return False

if __name__ == "__main__":
    h = store_password("password123")
    print("argon2 hash:", h)
    print("argon2 verify:", verify_password(h, "password123"))
    print("wrong password:", verify_password(h, "wrong"))
