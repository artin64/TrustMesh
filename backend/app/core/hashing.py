"""Streaming SHA-256 over the *original* bytes of an uploaded document."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import BinaryIO, Callable, Optional

CHUNK_SIZE = 1024 * 1024
HEAD_BYTES = 8192


class FileTooLarge(Exception):
    pass


class EmptyFile(Exception):
    pass


@dataclass(frozen=True)
class HashedStream:
    sha256: str
    size: int
    head: bytes


def hash_and_copy(
    read: Callable[[int], bytes], dest: Optional[BinaryIO], max_bytes: int
) -> HashedStream:
    """Read until EOF, hash every byte, optionally copy to ``dest``.

    Raises FileTooLarge as soon as the limit is exceeded (nothing more is
    read) and EmptyFile for zero-byte input.
    """
    digest = hashlib.sha256()
    size = 0
    head = b""
    while True:
        chunk = read(CHUNK_SIZE)
        if not chunk:
            break
        size += len(chunk)
        if size > max_bytes:
            raise FileTooLarge()
        if len(head) < HEAD_BYTES:
            head += chunk[: HEAD_BYTES - len(head)]
        digest.update(chunk)
        if dest is not None:
            dest.write(chunk)
    if size == 0:
        raise EmptyFile()
    return HashedStream(digest.hexdigest(), size, head)
