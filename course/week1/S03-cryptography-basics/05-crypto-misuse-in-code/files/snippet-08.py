# DocShare: stateless session cookie, no session store (session_cookie.py)
import json
import os
from base64 import urlsafe_b64decode, urlsafe_b64encode

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

KEY = bytes.fromhex(os.environ["SESSION_KEY_HEX"])  # 32 bytes, from the vault


def make_cookie(session: dict) -> str:
    iv = os.urandom(16)
    padder = padding.PKCS7(128).padder()
    data = padder.update(json.dumps(session).encode()) + padder.finalize()
    enc = Cipher(algorithms.AES(KEY), modes.CBC(iv)).encryptor()
    return urlsafe_b64encode(iv + enc.update(data) + enc.finalize()).decode()


def read_cookie(cookie: str) -> dict:
    raw = urlsafe_b64decode(cookie)
    dec = Cipher(algorithms.AES(KEY), modes.CBC(raw[:16])).decryptor()
    data = dec.update(raw[16:]) + dec.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return json.loads(unpadder.update(data) + unpadder.finalize())


if __name__ == "__main__":
    cookie = make_cookie({"role": "staff", "uid": 1042})
    print(cookie)
    print(read_cookie(cookie))
