import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from constants import NONCE_LEN
from format import pack, unpack
from kdf import derive_key, new_salt


def encrypt_bytes(plain: bytes, password: str) -> bytes:
    salt = new_salt()
    key = derive_key(password, salt)
    nonce = os.urandom(NONCE_LEN)
    ciphertext = AESGCM(key).encrypt(nonce, plain, None)
    return pack(salt, nonce, ciphertext)


def decrypt_bytes(blob: bytes, password: str) -> bytes:
    salt, nonce, ciphertext = unpack(blob)
    key = derive_key(password, salt)
    return AESGCM(key).decrypt(nonce, ciphertext, None)


def encrypt_file(in_path: str, out_path: str, password: str) -> None:
    with open(in_path, "rb") as src:
        plain = src.read()
    blob = encrypt_bytes(plain, password)
    with open(out_path, "wb") as dst:
        dst.write(blob)


def decrypt_file(in_path: str, out_path: str, password: str) -> None:
    with open(in_path, "rb") as src:
        blob = src.read()
    plain = decrypt_bytes(blob, password)
    with open(out_path, "wb") as dst:
        dst.write(plain)