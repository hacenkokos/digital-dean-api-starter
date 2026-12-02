import hashlib
from app.security.hashing import profiles


def hash_bytes(algorithm: str, data: bytes, mode: str = "whole") -> bytes:
    if not isinstance(data, bytes):
        raise TypeError("Payload must be bytes")
    if mode not in ("whole", "chunked"):
        raise ValueError("Unsupported operation mode")
    if algorithm not in profiles.PROFILES:
        raise ValueError(f"Unknown profile: {algorithm}")

    hasher = profiles.make_hasher(algorithm)

    if mode == "whole":
        hasher.update(data)
    else:
        # chunked mode - split by 16384 bytes
        chunk_size = 16384
        for i in range(0, len(data), chunk_size):
            hasher.update(data[i : i + chunk_size])

    return hasher.digest()


def hamming_bits(left: bytes, right: bytes) -> int:
    if not isinstance(left, bytes) or not isinstance(right, bytes):
        raise TypeError("Arguments must be bytes")
    if not left or not right:
        raise ValueError("Zero length not accepted for hamming distance")
    if len(left) != len(right):
        raise ValueError("Lengths must be identical for hamming distance")

    return sum((x ^ y).bit_count() for x, y in zip(left, right))


def prepare_operation(algorithm: str, data: bytes, mode: str = "whole"):
    if mode not in ("whole", "chunked"):
        raise ValueError("Unsupported operation mode")
    if algorithm not in profiles.PROFILES:
        raise ValueError(f"Unknown profile: {algorithm}")
    if not isinstance(data, bytes):
        raise TypeError("Payload must be bytes")

    if mode == "whole":

        def operation():
            hasher = profiles.make_hasher(algorithm)
            hasher.update(data)
            return hasher.digest()

        return operation
    else:
        # Pre-slice chunks outside the timer loop
        chunk_size = 16384
        chunks = tuple(data[i : i + chunk_size] for i in range(0, len(data), chunk_size))

        def operation():
            hasher = profiles.make_hasher(algorithm)
            for chunk in chunks:
                hasher.update(chunk)
            return hasher.digest()

        return operation
