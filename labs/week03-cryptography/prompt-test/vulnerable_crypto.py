"""
Week 3 — vulnerable_crypto.py with the password-storage mistake fixed.
"""
import random
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from Crypto.Cipher import AES  # pip install pycryptodome

ph = PasswordHasher()  # argon2id by default; salts every password automatically

def store_password(pw: str) -> str:
    return ph.hash(pw)

def verify_password(hash_: str, pw: str) -> bool:
    try:
        return ph.verify(hash_, pw)
    except VerifyMismatchError:
        return False

HARDCODED_KEY = b"0123456789abcdef"
def encrypt_ecb(data: bytes) -> bytes:
    cipher = AES.new(HARDCODED_KEY, AES.MODE_ECB)
    pad = 16 - (len(data) % 16)
    return cipher.encrypt(data + bytes([pad]) * pad)

def reset_token() -> str:
    return "".join(random.choice("0123456789") for _ in range(6))

if __name__ == "__main__":
    print("password:", store_password("password123"))
    print("ecb:", encrypt_ecb(b"A"*16 + b"A"*16).hex())
    print("token:", reset_token())
