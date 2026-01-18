"""
Authentication Request/Response Schemas
"""

from pydantic import BaseModel, Field, field_validator
from typing import Optional
from datetime import datetime


# ========================
# Request Schemas
# ========================

class LoginRequest(BaseModel):
    """Login credentials"""
    email: str = Field(..., example="user@example.com")
    password: str = Field(..., min_length=8)
    device_id: Optional[str] = Field(None, max_length=64)
    device_name: Optional[str] = Field(None, max_length=255)
    
    @field_validator('email')
    @classmethod
    def validate_email(cls, v):
        if '@' not in v:
            raise ValueError('Invalid email format')
        return v.lower()


class RefreshTokenRequest(BaseModel):
    """Refresh token rotation request"""
    refresh_token: str = Field(..., description="Current valid refresh token")
    device_id: Optional[str] = Field(None, max_length=64)


class LogoutRequest(BaseModel):
    """Logout request (current session or all sessions)"""
    all_sessions: bool = Field(False, description="Revoke all user sessions")
    refresh_token: Optional[str] = Field(None, description="Token to revoke (if not in header)")

