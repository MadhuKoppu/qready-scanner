"""Sample (intentionally vulnerable) auth service used to demo Q-Ready."""
import hashlib
import random
from cryptography.hazmat.primitives.asymmetric import rsa, ec, x25519
from cryptography.hazmat.primitives import hashes


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


def make_session_token() -> str:
    session_token = "".join(random.choice("abcdef0123456789") for _ in range(32))
    return session_token


def new_signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)


def new_device_key():
    return ec.generate_private_key(ec.SECP256R1())


def handshake_key():
    return x25519.X25519PrivateKey.generate()


def fingerprint(data: bytes) -> bytes:
    digest = hashes.Hash(hashes.SHA1())
    digest.update(data)
    return digest.finalize()
