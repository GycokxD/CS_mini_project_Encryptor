from constants import MAGIC, NONCE_LEN, SALT_LEN, VERSION

HEADER_LEN = 4 + 1 + SALT_LEN + NONCE_LEN
TAG_LEN = 16


def pack(salt: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    if len(salt) != SALT_LEN:
        raise ValueError("Salt must be 16 bytes")
    if len(nonce) != NONCE_LEN:
        raise ValueError("Nonce must be 12 bytes")
    return MAGIC + bytes([VERSION]) + salt + nonce + ciphertext


def unpack(blob: bytes):
    if len(blob) < HEADER_LEN + TAG_LEN:
        raise ValueError("File too short")
    if blob[:4] != MAGIC:
        raise ValueError("This file is not this utility file")
    version = blob[4]
    if version != VERSION:
        raise ValueError("Format version not supported")
    salt = blob[5:21]
    nonce = blob[21:33]
    ciphertext = blob[33:]
    return salt, nonce, ciphertext