import hashlib
import hmac
import secrets
import re

ITERATIONS = 600_000
SALT_BYTES = 16
DERIVED_BYTES = 32

def password_bytes(password: str, registration: bool = False) -> bytes:
    if not isinstance(password, str):
        raise ValueError("Password must be a string")
    
    if any(0xD800 <= ord(c) <= 0xDFFF for c in password):
        raise ValueError("Invalid surrogate pairs in password")
        
    if registration:
        if len(password) < 15 or len(password) > 128:
            raise ValueError("Password must be between 15 and 128 characters")
        if "\x00" in password:
            raise ValueError("Null byte is forbidden in registration password")
            
    encoded = password.encode("utf-8")
    if registration and len(encoded) > 512:
        raise ValueError("Password cannot exceed 512 bytes in UTF-8 representation")
        
    return encoded

def make_password_record(password: str) -> tuple[str, str]:
    pwd_bytes = password_bytes(password, registration=True)
    salt = secrets.token_bytes(SALT_BYTES)
    derived = hashlib.pbkdf2_hmac("sha256", pwd_bytes, salt, ITERATIONS, dklen=DERIVED_BYTES)
    
    return f"pbkdf2_sha256${ITERATIONS}${derived.hex()}", salt.hex()

def verify_password(password_candidate: str, password_record: str, salt_hex: str) -> bool:
    if not isinstance(password_record, str) or not isinstance(salt_hex, str):
        return False
        
    if len(password_record) > 200 or len(salt_hex) != 32:
        return False
        
    if not re.fullmatch(r"[0-9a-f]{32}", salt_hex):
        return False
        
    parts = password_record.split("$")
    if len(parts) != 3:
        return False
        
    algo, iterations_str, hash_hex = parts
    if algo != "pbkdf2_sha256" or iterations_str != "600000":
        return False
        
    if len(hash_hex) != 64 or not re.fullmatch(r"[0-9a-f]{64}", hash_hex):
        return False

    try:
        pwd_bytes = password_bytes(password_candidate, registration=False)
        salt_bytes = bytes.fromhex(salt_hex)
        expected_bytes = bytes.fromhex(hash_hex)
        
        candidate_bytes = hashlib.pbkdf2_hmac("sha256", pwd_bytes, salt_bytes, ITERATIONS, dklen=DERIVED_BYTES)
        return hmac.compare_digest(candidate_bytes, expected_bytes)
    except Exception:
        return False
