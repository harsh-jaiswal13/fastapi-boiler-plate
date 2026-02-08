"""
JWT Token Generation and Validation Utilities
"""

import hashlib
import secrets
from typing import Optional, Dict, Any
import jwt
from fastapi import HTTPException, status
from datetime import datetime, timezone, timedelta
from core.settings import get_settings

settings = get_settings()

SECRET_KEY = settings.JWT_SECRET_KEY                                # Use secrets.token_urlsafe(32)
ALGORITHM = settings.JWT_ALGORITHM
ACCESS_TOKEN_EXPIRE_MINUTES = settings.ACCESS_TOKEN_EXPIRE_MINUTES  # Short-lived
REFRESH_TOKEN_EXPIRE_DAYS = settings.REFRESH_TOKEN_EXPIRE_DAYS      # Long-lived


def create_access_token(
    user_id: int,
    email: str,
    session_id: str,
    expires_delta: Optional[timedelta] = None
) -> str:
    
    """
    Create short-lived access token (JWT).
    
    Contains: user_id, email, session_id, exp, iat, type
    """
    now = datetime.now(timezone.utc)
    
    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    
    payload = {
        "user_id": user_id,
        "email": email,
        "session_id": session_id,
        "exp": expire,
        "iat": now,
        "type": "access"
    }
    
    encoded_jwt = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


def create_refresh_token(
    user_id: int,
    session_id: str,
    family_id: str,
    rotation_count: int = 0,
    expires_delta: Optional[timedelta] = None
) -> str:
    """
    Create long-lived refresh token (JWT).
    
    Contains: user_id, session_id, family_id, rotation_count, exp, iat, type, jti
    """
    now = datetime.now(timezone.utc)
    
    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
    
    payload = {
        "user_id": user_id,
        "session_id": session_id,
        "family_id": family_id,
        "rotation_count": rotation_count,
        "exp": expire,
        "iat": now,
        "type": "refresh",
        "jti": secrets.token_urlsafe(16)  # JWT ID for uniqueness
    }

    encoded_jwt = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt 


def decode_token(token: str) -> Dict[str, Any]:
    """
    Decode and validate JWT token.
    
    Raises:
        HTTPException: If token is invalid, expired, or malformed
    """
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
            headers={"WWW-Authenticate": "Bearer"},
        )


def verify_token_type(payload: Dict[str, Any], expected_type: str):
    """Verify token is of expected type (access/refresh)"""
    if payload.get("type") != expected_type:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid token type. Expected {expected_type}",
        )


def hash_token(token: str) -> str:
    """Create SHA-256 hash of token for storage"""
    return hashlib.sha256(token.encode()).hexdigest()


def generate_family_id() -> str:
    """Generate unique family ID for refresh token rotation"""
    return secrets.token_urlsafe(24)


def generate_device_fingerprint(user_agent: Optional[str], ip: Optional[str]) -> str:
    """
    Generate simple device fingerprint.
    Note: MD5 is used here for fingerprinting, not security.
    """
    data = f"{user_agent or 'unknown'}:{ip or 'unknown'}"
    return hashlib.md5(data.encode()).hexdigest()


# Additional helper functions for better token management

def extract_token_from_header(authorization: str) -> str:
    """
    Extract token from Authorization header.
    Expected format: "Bearer <token>"
    """
    if not authorization:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization header missing"
        )
    
    parts = authorization.split()
    
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authorization header format. Expected: Bearer <token>"
        )
    
    return parts[1]


def validate_access_token(token: str) -> Dict[str, Any]:
    """
    Decode and validate access token.
    Returns payload if valid.
    """
    payload = decode_token(token)
    verify_token_type(payload, "access")
    return payload


def validate_refresh_token(token: str) -> Dict[str, Any]:
    """
    Decode and validate refresh token.
    Returns payload if valid.
    """
    payload = decode_token(token)
    verify_token_type(payload, "refresh")
    return payload


def get_token_expiry(token: str) -> Optional[datetime]:
    """
    Get expiration time from token without validating signature.
    Useful for checking expiry before attempting validation.
    """
    try:
        # Decode without verification
        payload = jwt.decode(token, options={"verify_signature": False})
        exp_timestamp = payload.get("exp")
        
        if exp_timestamp:
            return datetime.fromtimestamp(exp_timestamp, tz=timezone.utc)
        return None
    except Exception:
        return None


def is_token_expired(token: str) -> bool:
    """
    Check if token is expired without full validation.
    """
    expiry = get_token_expiry(token)
    if not expiry:
        return True
    
    return datetime.now(timezone.utc) > expiry