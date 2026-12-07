from datetime import datetime, timezone
import hashlib
import hmac
import secrets
from typing import Optional, Tuple

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.models.entities import Application, ApplicationApiKey


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def generate_api_key() -> Tuple[str, str, str]:
    """Generate (raw_key, key_prefix, key_hash). Only raw_key is shown once at creation."""
    raw_key = f"sai_{secrets.token_urlsafe(32)}"
    key_prefix = raw_key[:12]
    key_hash = hash_api_key(raw_key)
    return raw_key, key_prefix, key_hash


def extract_api_key(
    x_api_key: Optional[str],
    authorization: Optional[str],
) -> Optional[str]:
    if x_api_key and x_api_key.strip():
        return x_api_key.strip()
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
        return token or None
    return None


def authenticate_application(
    db: Session,
    x_api_key: Optional[str],
    authorization: Optional[str],
) -> Application:
    raw_key = extract_api_key(x_api_key, authorization)
    if not raw_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing API key. Provide X-API-Key or Authorization: Bearer <key>.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    candidate_hash = hash_api_key(raw_key)
    key_row = (
        db.query(ApplicationApiKey)
        .filter(
            ApplicationApiKey.key_hash == candidate_hash,
            ApplicationApiKey.is_active.is_(True),
        )
        .first()
    )
    if not key_row or not hmac.compare_digest(key_row.key_hash, candidate_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or revoked API key.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    app_row = (
        db.query(Application)
        .filter(Application.id == key_row.application_id, Application.is_active.is_(True))
        .first()
    )
    if not app_row:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Application associated with this API key is inactive.",
        )

    key_row.last_used_at = datetime.now(timezone.utc)
    db.commit()
    return app_row
