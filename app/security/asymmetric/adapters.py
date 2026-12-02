import secrets
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa, ec, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hpke import Suite, KEM, KDF, AEAD

class DecryptionError(Exception):
    pass

def generate_keypair(profile_type: str):
    if profile_type == "rsa-2048":
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        return private, private.public_key()
    elif profile_type == "rsa-3072":
        private = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        return private, private.public_key()
    elif profile_type == "x25519":
        private = x25519.X25519PrivateKey.generate()
        return private, private.public_key()
    elif profile_type == "p256":
        private = ec.generate_private_key(ec.SECP256R1())
        return private, private.public_key()
    raise ValueError("Unsupported profile type")

def encrypt(profile: str, public_key, message: bytes, context: bytes = b"digital-dean:practice-03:report-v1") -> bytes:
    oaep_padding = padding.OAEP(
        mgf=padding.MGF1(hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=context
    )
    if profile in ("rsa2048-oaep", "rsa3072-oaep"):
        return public_key.encrypt(message, oaep_padding)
    elif profile == "rsa3072-oaep-aes256gcm":
        aes_key = AESGCM.generate_key(bit_length=256)
        nonce = secrets.token_bytes(12)
        wrapped_key = public_key.encrypt(aes_key, oaep_padding)
        ciphertext = AESGCM(aes_key).encrypt(nonce, message, context)
        return wrapped_key + nonce + ciphertext
    elif profile in ("hpke-x25519-aes256gcm", "hpke-p256-aes256gcm"):
        kem = KEM.X25519 if profile == "hpke-x25519-aes256gcm" else KEM.P256
        suite = Suite(kem, KDF.HKDF_SHA256, AEAD.AES_256_GCM)
        return suite.encrypt(message, public_key, info=context)
    raise ValueError("Unsupported profile")

def decrypt(profile: str, private_key, envelope: bytes, context: bytes = b"digital-dean:practice-03:report-v1") -> bytes:
    oaep_padding = padding.OAEP(
        mgf=padding.MGF1(hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=context
    )
    try:
        if profile in ("rsa2048-oaep", "rsa3072-oaep"):
            return private_key.decrypt(envelope, oaep_padding)
        elif profile == "rsa3072-oaep-aes256gcm":
            if len(envelope) < 384 + 12 + 16:
                raise DecryptionError()
            wrapped_key = envelope[:384]
            nonce = envelope[384:396]
            ciphertext = envelope[396:]
            aes_key = private_key.decrypt(wrapped_key, oaep_padding)
            return AESGCM(aes_key).decrypt(nonce, ciphertext, context)
        elif profile in ("hpke-x25519-aes256gcm", "hpke-p256-aes256gcm"):
            kem = KEM.X25519 if profile == "hpke-x25519-aes256gcm" else KEM.P256
            suite = Suite(kem, KDF.HKDF_SHA256, AEAD.AES_256_GCM)
            return suite.decrypt(envelope, private_key, info=context)
    except Exception as exc:
        raise DecryptionError("Verification failed") from exc
    raise ValueError("Unsupported profile")
