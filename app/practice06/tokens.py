import jwt
import re
from datetime import datetime, timezone
import secrets
from .config import SecuritySettings

REQUIRED = ["sub", "iss", "aud", "iat", "nbf", "exp", "jti", "token_use"]

class BadToken(Exception):
    """Виняток для будь-якого невалідного токена."""
    pass

def issue_access_token(user_id: int, settings: SecuritySettings) -> str:
    now = int(datetime.now(timezone.utc).timestamp())
    claims = {
        "sub": str(user_id),
        "iss": settings.issuer,
        "aud": settings.audience,
        "iat": now,
        "nbf": now,
        "exp": now + 900,
        "jti": secrets.token_hex(16),
        "token_use": "access"
    }
    return jwt.encode(claims, settings.key, algorithm="HS256", headers={"typ": "JWT"})

def read_access_token(token: str, settings: SecuritySettings) -> int:
    if not isinstance(token, str) or not token:
        raise BadToken("Token must be a non-empty string")
    if len(token) > 4096:
        raise BadToken("Token is oversized")
        
    try:
        header = jwt.get_unverified_header(token)
        if set(header.keys()) != {"alg", "typ"} or header.get("alg") != "HS256" or header.get("typ") != "JWT":
            raise BadToken("Malformed token header profile")
            
        payload = jwt.decode(
            token,
            settings.key,
            algorithms=["HS256"],
            issuer=settings.issuer,
            audience=settings.audience,
            leeway=0,
            options={"require": REQUIRED, "strict_aud": True}
        )
        
        if len(payload) != len(REQUIRED):
            raise BadToken("Extra claims are forbidden")
            
        if payload.get("token_use") != "access":
            raise BadToken("Invalid token use scope")
            
        iat = payload.get("iat")
        nbf = payload.get("nbf")
        exp = payload.get("exp")
        
        if isinstance(iat, bool) or not isinstance(iat, int):
            raise BadToken("iat must be strict integer")
        if isinstance(nbf, bool) or not isinstance(nbf, int):
            raise BadToken("nbf must be strict integer")
        if isinstance(exp, bool) or not isinstance(exp, int):
            raise BadToken("exp must be strict integer")
            
        if iat != nbf:
            raise BadToken("iat and nbf must be identical")
            
        if exp - iat != 900:
            raise BadToken("Token lifetime must be exactly 900 seconds")
            
        jti = payload.get("jti")
        if not isinstance(jti, str) or len(jti) != 32 or not re.fullmatch(r"[0-9a-f]{32}", jti):
            raise BadToken("Invalid jti encoding layout")
            
        sub = payload.get("sub")
        if not isinstance(sub, str) or not re.fullmatch(r"[1-9][0-9]*", sub):
            raise BadToken("Subject must be a canonical positive decimal layout")
            
        user_id = int(sub)
        if user_id >= 9223372036854775807:
            raise BadToken("Subject exceeds database integer bounds")
            
        return user_id
    except jwt.PyJWTError as e:
        raise BadToken(str(e))
