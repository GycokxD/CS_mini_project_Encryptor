import os

from argon2.low_level import Type, hash_secret_raw

from constants import KEY_LEN, SALT_LEN

TIME_COST = 3
MEMORY_COST = 65536
PARALLELISM = 4


def new_salt() -> bytes:
    return os.urandom(SALT_LEN)


def derive_key(password: str, salt: bytes) -> bytes:
    if password == "":
        raise ValueError("Password cannot be empty")
    if len(salt) != SALT_LEN:
        raise ValueError("Salt must be 16 bytes long")
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=TIME_COST,
        memory_cost=MEMORY_COST,
        parallelism=PARALLELISM,
        hash_len=KEY_LEN,
        type=Type.ID,
    )