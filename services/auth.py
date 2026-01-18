"""
Authentication Service - Business Logic
"""
from datetime import datetime, timedelta
from typing import Optional, Tuple, Dict, Any
from fastapi import HTTPException, status
# from sqlalchemy.orm import Session
from passlib.context import CryptContext
from core.security import verifyPasswordHash
from repositories.auth import AuthRepository
from utils.token import (
    create_access_token,
    create_refresh_token,
    decode_token,
    verify_token_type,
    hash_token,
    generate_family_id,
    ACCESS_TOKEN_EXPIRE_MINUTES,
    REFRESH_TOKEN_EXPIRE_DAYS
)
from schemas.response.auth import TokenPair, SessionInfo
from repositories.auth import AuthRepository
# Password hashing
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


class AuthService:
    """Service for authentication operations"""

    def __init__(self, auth_repository: AuthRepository):
        self.repo = auth_repository
    # ========================
    # Login
    # ========================
    
    async def login(
        self,
        email: str,
        password: str,
        device_id: Optional[str],
        device_name: Optional[str],
        user_agent: Optional[str],
        ip_address: Optional[str]
    ) -> Tuple[Dict[str, Any], str, TokenPair]:
        """
        Authenticate user and create new session.
        Returns: (user_data, session_id, tokens)
        """
        # Get user from database (you'll need to implement this)
        user = await self.repo.get_user_by_email(email)
        if not user or not await verifyPasswordHash(password, user.hashed_password):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Incorrect email or password"
            )
        
        # Check if user is active
        if not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Account is disabled"
            )
        
        # Generate token family and tokens
        family_id = generate_family_id()

        refresh_token = create_refresh_token(
            user_id=user.id,
            session_id="",  # Placeholder, will update
            family_id=family_id,
            rotation_count=0
        )
     
        # Create session
        session = await self.repo.create_session(
            user_id=user.id,
            family_id=family_id,
            token_hash=hash_token(refresh_token),
            device_id=device_id,
            device_name=device_name or "Unknown Device",
            user_agent=user_agent,
            ip_address=ip_address,
            expires_at=datetime.utcnow() + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
        )
        
        # Create access token with session ID
        access_token = create_access_token(
            user_id=user.id,
            email=user.email,
            session_id=session.id
        )
        
        # Recreate refresh token with actual session ID
        refresh_token = create_refresh_token(
            user_id=user.id,
            session_id=session.id,
            family_id=family_id,
            rotation_count=0
        )
        
        # Update session with correct token hash
        self.repo.update_session_token(
            session=session,
            new_token_hash=hash_token(refresh_token),
            rotation_count=0
        )
        
        tokens = TokenPair(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_in=ACCESS_TOKEN_EXPIRE_MINUTES * 60
        )
        
        user_data = {
            "id": user.id,
            "email": user.email,
            "name": getattr(user, 'name', None)
        }
        
        return user_data, session.id, tokens
    
    # ========================
    # Token Refresh (Rotation)
    # ========================
    
    async def refresh_tokens(
        self,
        refresh_token: str,
        ip_address: Optional[str]
    ) -> TokenPair:
        """
        Rotate refresh token and issue new access token.
        
        Implements automatic reuse detection:
        - If old token is reused, entire family is revoked
        """
        # Decode and validate refresh token
        try:
            payload = decode_token(refresh_token)
            verify_token_type(payload, "refresh")
        except HTTPException:
            raise
        
        user_id = payload["user_id"]
        session_id = payload["session_id"]
        family_id = payload["family_id"]
        rotation_count = payload["rotation_count"]
        
        # Check if token is blacklisted
        token_hash = hash_token(refresh_token)
        if self.repo.is_token_blacklisted(token_hash):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token has been revoked"
            )
        
        # Get session
        session = self.repo.get_session_by_id(session_id)
        if not session:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session not found"
            )
        
        if not session.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session has been revoked"
            )
        
        # REUSE DETECTION: Check if token hash matches current session token
        if session.current_refresh_token_hash != token_hash:
            # Token reuse detected! Revoke entire family
            self.repo.revoke_family_sessions(family_id, "token_reuse")
            self.repo.add_to_blacklist(
                token_hash=token_hash,
                family_id=family_id,
                user_id=user_id,
                reason="token_reuse",
                expires_at=session.expires_at
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token reuse detected. All sessions revoked."
            )
        
        # Blacklist current token (it's being rotated)
        self.repo.add_to_blacklist(
            token_hash=token_hash,
            family_id=family_id,
            user_id=user_id,
            reason="rotated",
            expires_at=session.expires_at
        )
        
        # Generate new tokens (same family, incremented rotation)
        new_rotation_count = rotation_count + 1
        
        new_refresh_token = create_refresh_token(
            user_id=user_id,
            session_id=session_id,
            family_id=family_id,
            rotation_count=new_rotation_count
        )
        
        new_access_token = create_access_token(
            user_id=user_id,
            email=payload.get("email", ""),  # Could fetch from DB
            session_id=session_id
        )
        
        # Update session with new token hash
        await self.repo.update_session_token(
            session=session,
            new_token_hash=hash_token(new_refresh_token),
            rotation_count=new_rotation_count
        )
        
        return TokenPair(
            access_token=new_access_token,
            refresh_token=new_refresh_token,
            expires_in=ACCESS_TOKEN_EXPIRE_MINUTES * 60
        )
    
    # ========================
    # Logout
    # ========================
    
    async def logout(
        self,
        refresh_token: str,
        all_sessions: bool = False
    ) -> int:
        """
        Logout user (revoke session).
        
        Returns: Number of sessions revoked
        """
        # Decode token
        try:
            payload = decode_token(refresh_token)
            verify_token_type(payload, "refresh")
        except HTTPException:
            # Even if token is invalid, try to revoke
            return 0
        
        user_id = payload["user_id"]
        session_id = payload["session_id"]
        family_id = payload["family_id"]
        
        # Blacklist current token
        token_hash = hash_token(refresh_token)
        session = self.repo.get_session_by_id(session_id)
        
        if session:
            self.repo.add_to_blacklist(
                token_hash=token_hash,
                family_id=family_id,
                user_id=user_id,
                reason="logout",
                expires_at=session.expires_at
            )
        
        if all_sessions:
            # Revoke all user sessions
            count = self.repo.revoke_user_sessions(user_id, "logout")
            self.repo.blacklist_user_tokens(
                user_id,
                "logout",
                datetime.utcnow() + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
            )
            return count
        else:
            # Revoke only current session
            if session:
                self.repo.revoke_session(session, "logout")
                return 1
            return 0
    
    # ========================
    # Session Management
    # ========================
    
    async def get_active_sessions(
        self,
        user_id: int,
        current_session_id: Optional[str] = None
    ) -> list[SessionInfo]:
        """Get all active sessions for a user"""
        sessions = self.repo.get_user_active_sessions(user_id)
        
        return [
            SessionInfo(
                id=s.id,
                device_name=s.device_name,
                device_id=s.device_id,
                ip_address=s.ip_address,
                user_agent=s.user_agent,
                created_at=s.created_at,
                last_activity=s.last_activity,
                is_current=(s.id == current_session_id)
            )
            for s in sessions
        ]
    
    async def revoke_session_by_id(
        self,
        user_id: int,
        session_id: str
    ) -> bool:
        """Revoke a specific session (for "sign out of device X")"""
        session = self.repo.get_session_by_id(session_id)
        
        if not session or session.user_id != user_id:
            return False
        
        # Blacklist the session's token
        self.repo.add_to_blacklist(
            token_hash=session.current_refresh_token_hash,
            family_id=session.refresh_token_family,
            user_id=user_id,
            reason="user_revoke",
            expires_at=session.expires_at
        )
        
        self.repo.revoke_session(session, "user_revoke")
        return True
    