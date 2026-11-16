import hashlib
import os

def store_password(pw: str) -> str:
    # Add a random salt so identical passwords get different hashes
    salt = os.urandom(16)
    return salt.hex() + "$" + hashlib.sha256(salt + pw.encode()).hexdigest()

def verify_password(stored: str, pw: str) -> bool:
    salt_hex, digest = stored.split("$", 1)
    salt = bytes.fromhex(salt_hex)
    return hashlib.sha256(salt + pw.encode()).hexdigest() == digest

if __name__ == "__main__":
    h = store_password("password123")
    print("ai hash:", h)
    print("ai verify:", verify_password(h, "password123"))
