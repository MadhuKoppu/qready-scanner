"""File checksum helper."""
import hashlib


def file_checksum(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()
