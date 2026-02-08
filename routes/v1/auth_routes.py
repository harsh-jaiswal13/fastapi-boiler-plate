"""
Authentication API Routes
"""

from fastapi import APIRouter, Depends, HTTPException, status, Request, Header
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
from typing import Optional
from routes.dependencies import get_auth_service,get_current_user
from schemas.request.auth import (
    LoginRequest,
    RefreshTokenRequest,
    LogoutRequest
)
from schemas.response.auth import (
    LogoutResponse,
    SessionListResponse,
    ErrorResponse,
    LoginResponse,
    TokenPair
)

from services.auth import AuthService
from utils.token import decode_token, verify_token_type


# Security scheme
security = HTTPBearer()

# Router
auth_router = APIRouter(prefix="", tags=["Authentication"])




# ========================
# Authentication Routes
# ========================

@auth_router.post("/login", response_model=LoginResponse, status_code=status.HTTP_200_OK)
async def login(
    request: LoginRequest,
    req: Request,
    service: AuthService = Depends(get_auth_service)
):
    """
        Login endpoint - creates new session and returns tokens.
        Returns access token (15 min) and refresh token (30 days).
    """

    # Extract client info
    user_agent = req.headers.get("user-agent")
    ip_address = req.client.host if req.client else None
    try:
        user_data, session_id, tokens = await service.login(
            email=request.email,
            password=request.password,
            device_id=request.device_id,
            device_name=request.device_name,
            user_agent=user_agent,
            ip_address=ip_address
        )
        
        return LoginResponse(
            user_id=user_data["id"],
            email=user_data["email"],
            session_id=session_id,
            tokens=tokens
        )
    
    except HTTPException as e:
        raise e
    except Exception as e:
        print("Login error:", e)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Login failed"
        )


@auth_router.post("/refresh", response_model=TokenPair, status_code=status.HTTP_200_OK)
async def refresh_token(
    request: RefreshTokenRequest,
    req: Request,
    service: AuthService = Depends(get_auth_service)
):
    """
    Refresh token endpoint - rotates refresh token and issues new access token.
    
    Implements automatic reuse detection:
    - Old tokens are blacklisted
    - Reused tokens trigger family revocation
    """
    
    ip_address = req.client.host if req.client else None
    
    try:
        tokens = await service.refresh_tokens(
            refresh_token=request.refresh_token,
            ip_address=ip_address
        )
        return tokens
    
    except HTTPException as e:
        raise e
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Token refresh failed"
        )


@auth_router.post("/logout", response_model=LogoutResponse, status_code=status.HTTP_200_OK)
async def logout(
    request: LogoutRequest,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    service: AuthService = Depends(get_auth_service)
):
    """
    Logout endpoint - revokes current session or all sessions.
    
    - all_sessions=false: Logout current device only
    - all_sessions=true: Logout all devices
    """
    
    # Get refresh token from request body or decode from access token
    if request.refresh_token:
        refresh_token = request.refresh_token
    else:
        # Try to get from access token payload (not recommended, but fallback)
        access_token = credentials.credentials
        try:
            payload = decode_token(access_token)
            session = await service.repo.get_session_by_id(payload["session_id"])
            if not session:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Refresh token required"
                )
            # Would need to reconstruct or have stored - better to require it
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Refresh token required in request body"
            )
        except Exception:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Refresh token required"
            )
    
    try:
        sessions_revoked = await service.logout(
            refresh_token=refresh_token,
            all_sessions=request.all_sessions
        )
        
        message = "Logged out successfully"
        if request.all_sessions:
            message = f"Logged out from all devices"
        
        return LogoutResponse(
            message=message,
            sessions_revoked=sessions_revoked
        )
    
    except HTTPException as e:
        raise e
    except Exception as e:
        # Even if logout fails, return success to prevent token fishing
        return LogoutResponse(
            message="Logout processed",
            sessions_revoked=0
        )


# ========================
# Session Management Routes
# ========================

@auth_router.get("/sessions", response_model=SessionListResponse)
async def get_sessions(
    current_user: dict = Depends(get_current_user),
    service: AuthService = Depends(get_auth_service)
):
    """
    Get all active sessions for current user.
    Shows devices, last activity, etc.
    """
    
    sessions =await service.get_active_sessions(
        user_id=current_user["user_id"],
        current_session_id=current_user["session_id"]
    )
    
    return SessionListResponse(
        sessions=sessions,
        total=len(sessions)
    )


@auth_router.delete("/sessions/{session_id}", response_model=LogoutResponse)
async def revoke_session(
    session_id: str,
    current_user: dict = Depends(get_current_user),
    service: AuthService = Depends(get_auth_service)
):
    """
    Revoke a specific session by ID.
    Useful for "Sign out of Device X" feature.
    """
    
    success = await service.revoke_session_by_id(
        user_id=current_user["user_id"],
        session_id=session_id
    )
    
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Session not found or already revoked"
        )
    
    return LogoutResponse(
        message="Session revoked successfully",
        sessions_revoked=1
    )


# ========================
# Health Check / Test Route
# ========================

@auth_router.get("/me")
async def get_current_user_info(
    current_user: dict = Depends(get_current_user)
):
    """
    Test endpoint to verify access token.
    Returns current user info from token.
    """
    return {
        "user_id": current_user["user_id"],
        "email": current_user["email"],
        "session_id": current_user["session_id"]
    }