"""
Authentication Request/Response Schemas
"""

from pydantic import BaseModel, Field, field_validator
from typing import Optional
from datetime import datetime


class TokenPair(BaseModel):
    """Access and refresh token pair"""
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int = Field(..., description="Access token TTL in seconds")
    
    class Config:
        json_schema_extra = {
            "example": {
                "access_token": "eyJhbGc...",
                "refresh_token": "eyJhbGc...",
                "token_type": "bearer",
                "expires_in": 900
            }
        }


class LoginResponse(BaseModel):
    """Successful login response"""
    user_id: int
    email: str
    session_id: str
    tokens: TokenPair
    
    class Config:
        json_schema_extra = {
            "example": {
                "user_id": 123,
                "email": "user@example.com",
                "session_id": "550e8400-e29b-41d4-a716-446655440000",
                "tokens": {
                    "access_token": "eyJhbGc...",
                    "refresh_token": "eyJhbGc...",
                    "token_type": "bearer",
                    "expires_in": 900
                }
            }
        }


class SessionInfo(BaseModel):
    """Active session information"""
    id: str
    device_name: Optional[str]
    device_id: Optional[str]
    ip_address: Optional[str]
    user_agent: Optional[str]
    created_at: datetime
    last_activity: datetime
    is_current: bool = Field(False, description="Is this the current session")
    
    class Config:
        from_attributes = True


class SessionListResponse(BaseModel):
    """List of active sessions"""
    sessions: list[SessionInfo]
    total: int


class LogoutResponse(BaseModel):
    """Logout confirmation"""
    message: str
    sessions_revoked: int = Field(..., description="Number of sessions terminated")


class ErrorResponse(BaseModel):
    """Error response"""
    error: str
    detail: Optional[str] = None
    
    class Config:
        json_schema_extra = {
            "example": {
                "error": "invalid_token",
                "detail": "Token has been revoked"
            }
        }