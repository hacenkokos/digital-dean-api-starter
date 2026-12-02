import os
from functools import lru_cache
from pydantic import BaseModel, ConfigDict

class SecuritySettings(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    key: bytes
    issuer: str = "digital-dean-api"
    audience: str = "digital-dean-api:access"

    def __init__(self, key: bytes, **kwargs):
        super().__init__(key=key, **kwargs)

@lru_cache(maxsize=1)
def get_settings() -> SecuritySettings:
    secret_hex = os.getenv("DEAN_JWT_SECRET_HEX")
    if not secret_hex:
        raise ValueError("DEAN_JWT_SECRET_HEX variable is missing")
    if len(secret_hex) < 64 or len(secret_hex) % 2 != 0:
        raise ValueError("Invalid secret hex length")
    try:
        key_bytes = bytes.fromhex(secret_hex)
    except ValueError:
        raise ValueError("Secret is not a valid hex string")
    return SecuritySettings(key=key_bytes)

def get_security_settings() -> SecuritySettings:
    return get_settings()
