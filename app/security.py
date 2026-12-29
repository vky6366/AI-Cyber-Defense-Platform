from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

import jwt
from fastapi import Depends, Header, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.db import get_db
from app.models import ApiKey, User, utcnow

PBKDF2_ITERATIONS = 210_000
API_KEY_PREFIX = "kvch_live_"
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


# --------------------------------------------------------------------------- passwords
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, iterations, salt_hex, digest_hex = encoded.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iterations)
        )
        return hmac.compare_digest(digest.hex(), digest_hex)
    except Exception:
        return False


def validate_password(password: str) -> None:
    if not isinstance(password, str) or len(password) < 8:
        raise HTTPException(status_code=422, detail="Password must be at least 8 characters long.")
    if len(password) > 128:
        raise HTTPException(status_code=422, detail="Password must be at most 128 characters long.")
    if password.lower() in {"password", "12345678", "qwertyui", "password1"}:
        raise HTTPException(status_code=422, detail="Password is too common. Choose a stronger password.")


def validate_email(email: str) -> str:
    email = (email or "").strip().lower()
    if len(email) > 255 or not EMAIL_RE.match(email):
        raise HTTPException(status_code=422, detail="Enter a valid email address.")
    return email


# --------------------------------------------------------------------------- tokens
def create_access_token(user: User) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user.id,
        "org": user.org_id,
        "role": user.role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.jwt_ttl_minutes)).timestamp()),
        "type": "access",
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm="HS256")


def decode_access_token(token: str) -> dict:
    try:
        payload = jwt.decode(token, settings.jwt_secret, algorithms=["HS256"])
    except jwt.PyJWTError as exc:  # expired, tampered, malformed
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    if payload.get("type") != "access" or not payload.get("sub") or not payload.get("org"):
        raise HTTPException(status_code=401, detail="Invalid session token.")
    return payload


# --------------------------------------------------------------------------- API keys
def generate_api_key() -> tuple[str, str, str]:
    """Return (plaintext_key, prefix, sha256_hash)."""
    token = API_KEY_PREFIX + secrets.token_urlsafe(24)
    prefix = token[: len(API_KEY_PREFIX) + 6]
    return token, prefix, hash_api_key(token)


def hash_api_key(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def api_key_prefix(token: str) -> str:
    return token[: len(API_KEY_PREFIX) + 6]


# --------------------------------------------------------------------------- principal
@dataclass(frozen=True)
class Principal:
    org_id: str
    role: str  # owner | analyst | viewer
    actor_type: str  # user | api_key
    user_id: Optional[str] = None
    email: Optional[str] = None
    name: Optional[str] = None
    key_id: Optional[str] = None

    @property
    def actor_key(self) -> str:
        return self.user_id or (f"key:{self.key_id}" if self.key_id else "system")


def _unauthorized(detail: str = "Authentication required.") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_principal(
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> Principal:
    """Resolve either a user JWT or an organisation API key into a Principal."""
    bearer = None
    if authorization and authorization.lower().startswith("bearer "):
        bearer = authorization[7:].strip()
    token = x_api_key or bearer
    if not token:
        raise _unauthorized()

    # API key auth
    if token.startswith(API_KEY_PREFIX):
        prefix = api_key_prefix(token)
        key = db.scalar(select(ApiKey).where(ApiKey.prefix == prefix))
        if key is None or key.revoked_at is not None:
            raise _unauthorized("Invalid or revoked API key.")
        if not hmac.compare_digest(key.key_hash, hash_api_key(token)):
            raise _unauthorized("Invalid or revoked API key.")
        key.last_used_at = utcnow()
        db.commit()
        return Principal(
            org_id=key.org_id,
            role="analyst",
            actor_type="api_key",
            key_id=key.id,
            name=key.name,
        )

    # JWT auth
    payload = decode_access_token(token)
    user = db.scalar(select(User).where(User.id == payload["sub"], User.org_id == payload["org"]))
    if user is None or not user.is_active:
        raise _unauthorized("User account is inactive.")
    return Principal(
        org_id=user.org_id,
        role=user.role,
        actor_type="user",
        user_id=user.id,
        email=user.email,
        name=user.name,
    )


def require_role(*roles: str) -> Callable[..., Principal]:
    allowed = set(roles)

    def _dependency(principal: Principal = Depends(get_principal)) -> Principal:
        if principal.role not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Your role does not allow this action.",
            )
        return principal

    return _dependency
