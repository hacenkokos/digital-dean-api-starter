from dataclasses import dataclass
from typing import Literal

@dataclass(frozen=True)
class ProfileConfig:
    key_profile: Literal["rsa-2048", "rsa-3072", "x25519", "p256"]
    sizes: list[int]  

PROFILES = {
    "rsa2048-oaep": ProfileConfig(key_profile="rsa-2048", sizes=[64]),
    "rsa3072-oaep": ProfileConfig(key_profile="rsa-3072", sizes=[64]),
    "rsa3072-oaep-aes256gcm": ProfileConfig(key_profile="rsa-3072", sizes=[1024, 65536, 1048576]),
    "hpke-x25519-aes256gcm": ProfileConfig(key_profile="x25519", sizes=[1024, 65536, 1048576]),
    "hpke-p256-aes256gcm": ProfileConfig(key_profile="p256", sizes=[1024, 65536, 1048576]),
}

KEY_BYTES = {
    "rsa2048-oaep": 256,
    "rsa3072-oaep": 384,
    "rsa3072-oaep-aes256gcm": 384,
    "hpke-x25519-aes256gcm": 32,
    "hpke-p256-aes256gcm": 65,
}

BACKENDS = ("cryptography",)

def oaep_max_bytes(key_bits: int) -> int:
    if key_bits not in (2048, 3072):
        raise ValueError("unsupported RSA key size")
    return key_bits // 8 - 2 * 32 - 2

def expected_ciphertext_bytes(profile: str, payload_bytes: int) -> int:
    """Розрахунок довжини сирого двійкового конверта (Таблиця 2)"""
    if profile == "rsa2048-oaep":
        return 256
    elif profile == "rsa3072-oaep":
        return 384
    elif profile == "rsa3072-oaep-aes256gcm":
        return payload_bytes + 412
    elif profile == "hpke-x25519-aes256gcm":
        return payload_bytes + 48
    elif profile == "hpke-p256-aes256gcm":
        return payload_bytes + 81
    raise ValueError("Unknown profile")
