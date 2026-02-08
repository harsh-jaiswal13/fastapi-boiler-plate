# services/auth_service.py
"""
Authentication Service - Business Logic with Redis Integration
"""
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple, Dict, Any
from fastapi import HTTPException, status
from core.security import verifyPasswordHash
from repositories.auth import AuthRepository
from services.redis_cache import RedisCacheService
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


class AuthService:
    """Service for authentication operations"""

    def __init__(
        self,
        auth_repository: AuthRepository,
        redis_cache: RedisCacheService
    ):
        self.repo = auth_repository
        self.cache = redis_cache
    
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
        # Get user from database
        user = await self.repo.get_user_by_email(email)
        if not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Incorrect email or password"
            )
        
        # Extract values before commits (prevent lazy loading issues)
        user_id: int = user.id
        user_email: str = user.email
        user_hashed_password: str = user.hashed_password
        user_is_active: bool = user.is_active
        user_name: Optional[str] = getattr(user, 'name', None)
        
        # Verify password
        is_valid = await verifyPasswordHash(password, user_hashed_password)
        if not is_valid:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Incorrect email or password"
            )
        
        # Check if user is active
        if not user_is_active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Account is disabled"
            )
        
        # Generate token family
        family_id = generate_family_id()
        
        # Create session
        expires_at = datetime.now(timezone.utc) + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
        session = await self.repo.create_session(
            user_id=user_id,
            family_id=family_id,
            token_hash="temporary",
            device_id=device_id,
            device_name=device_name or "Unknown Device",
            user_agent=user_agent,
            ip_address=ip_address,
            expires_at=expires_at
        )
        
        session_id: str = session.id
        
        # Create tokens
        access_token = create_access_token(
            user_id=user_id,
            email=user_email,
            session_id=session_id
        )
        
        refresh_token = create_refresh_token(
            user_id=user_id,
            session_id=session_id,
            family_id=family_id,
            rotation_count=0
        )
        
        # Update session with correct token hash
        await self.repo.update_session_token(
            session=session,
            new_token_hash=hash_token(refresh_token),
            rotation_count=0
        )
        
        # Cache session in Redis for fast lookups
        await self.cache.cache_session(
            session_id=session_id,
            session_data={
                "user_id": user_id,
                "email": user_email,
                "device_name": device_name,
                "is_active": True,
                "created_at": datetime.now(timezone.utc).isoformat()
            },
            expires_in_seconds=REFRESH_TOKEN_EXPIRE_DAYS * 24 * 3600
        )
        
        # Track user session
        await self.cache.add_user_session(user_id, session_id)
        
        tokens = TokenPair(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_in=ACCESS_TOKEN_EXPIRE_MINUTES * 60
        )
        
        user_data = {
            "id": user_id,
            "email": user_email,
            "name": user_name
        }
        
        return user_data, session_id, tokens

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
        
        token_hash = hash_token(refresh_token)
        
        # Check Redis blacklists first (fast path)
        if await self.cache.is_token_blacklisted(token_hash):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token has been revoked"
            )
        
        if await self.cache.is_session_blacklisted(session_id):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session has been revoked"
            )
        
        if await self.cache.is_family_blacklisted(family_id):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token family has been revoked"
            )
        
        # Get session from database
        session = await self.repo.get_session_by_id(session_id)
        if not session:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session not found"
            )
        
        # Extract session values
        session_is_active = session.is_active
        session_token_hash = session.current_refresh_token_hash
        session_expires_at = session.expires_at
        
        if not session_is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session has been revoked"
            )
        
        # REUSE DETECTION
        if session_token_hash != token_hash:
            # Token reuse detected! Revoke entire family
            ttl = self.cache.calculate_ttl(session_expires_at)
            
            # Blacklist family in Redis
            await self.cache.blacklist_token_family(
                family_id=family_id,
                user_id=user_id,
                reason="token_reuse",
                expires_in_seconds=ttl
            )
            
            # Blacklist in database
            await self.repo.revoke_family_sessions(family_id, "token_reuse")
            await self.repo.add_to_blacklist(
                token_hash=token_hash,
                family_id=family_id,
                user_id=user_id,
                reason="token_reuse",
                expires_at=session_expires_at
            )
            
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token reuse detected. All sessions revoked."
            )
        
        # Calculate TTL for blacklist
        ttl = self.cache.calculate_ttl(session_expires_at)
        
        # Blacklist current token (it's being rotated)
        await self.cache.blacklist_token(
            token_hash=token_hash,
            user_id=user_id,
            reason="rotated",
            expires_in_seconds=ttl
        )
        
        await self.repo.add_to_blacklist(
            token_hash=token_hash,
            family_id=family_id,
            user_id=user_id,
            reason="rotated",
            expires_at=session_expires_at
        )
        
        # Generate new tokens
        new_rotation_count = rotation_count + 1
        
        new_refresh_token = create_refresh_token(
            user_id=user_id,
            session_id=session_id,
            family_id=family_id,
            rotation_count=new_rotation_count
        )
        
        new_access_token = create_access_token(
            user_id=user_id,
            email=payload.get("email", ""),
            session_id=session_id
        )
        
        # Update session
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
        try:
            payload = decode_token(refresh_token)
            verify_token_type(payload, "refresh")
        except HTTPException:
            return 0
        
        user_id = payload["user_id"]
        session_id = payload["session_id"]
        family_id = payload["family_id"]
        
        token_hash = hash_token(refresh_token)
        session = await self.repo.get_session_by_id(session_id)
        
        if all_sessions:
            # ========================
            # Logout from ALL devices
            # ========================
            
            # Set user-wide blacklist in Redis
            blacklist_before = datetime.now(timezone.utc)
            ttl = REFRESH_TOKEN_EXPIRE_DAYS * 24 * 3600  # Max TTL
            
            await self.cache.blacklist_user(
                user_id=user_id,
                reason="logout_all",
                blacklist_before=blacklist_before,
                expires_in_seconds=ttl
            )
            
            # Blacklist all user sessions in Redis
            user_sessions = await self.cache.get_user_sessions(user_id)
            for sid in user_sessions:
                await self.cache.blacklist_session(
                    session_id=sid,
                    user_id=user_id,
                    reason="logout_all",
                    expires_in_seconds=ttl
                )
                await self.cache.invalidate_session_cache(sid)
            
            # Clear user sessions set
            await self.cache.clear_user_sessions(user_id)
            
            # Revoke in database
            count = await self.repo.revoke_user_sessions(user_id, "logout_all")
            await self.repo.blacklist_user_tokens(
                user_id,
                "logout_all",
                datetime.now(timezone.utc) + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
            )
            
            return count
        else:
            # ========================
            # Logout from current device only
            # ========================
            if session:
                session_expires_at = session.expires_at
                ttl = self.cache.calculate_ttl(session_expires_at)
                
                # Blacklist session in Redis
                await self.cache.blacklist_session(
                    session_id=session_id,
                    user_id=user_id,
                    reason="logout",
                    expires_in_seconds=ttl
                )
                
                # Blacklist token in Redis
                await self.cache.blacklist_token(
                    token_hash=token_hash,
                    user_id=user_id,
                    reason="logout",
                    expires_in_seconds=ttl
                )
                
                # Invalidate session cache
                await self.cache.invalidate_session_cache(session_id)
                
                # Remove from user sessions
                await self.cache.remove_user_session(user_id, session_id)
                
                # Database operations
                await self.repo.add_to_blacklist(
                    token_hash=token_hash,
                    family_id=family_id,
                    user_id=user_id,
                    reason="logout",
                    expires_at=session_expires_at
                )
                await self.repo.revoke_session(session, "logout")
                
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
        sessions = await self.repo.get_user_active_sessions(user_id)
        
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
        """Revoke a specific session"""
        session = await self.repo.get_session_by_id(session_id)
        
        if not session:
            return False
            
        # Extract values
        session_user_id = session.user_id
        session_token_hash = session.current_refresh_token_hash
        session_family = session.refresh_token_family
        session_expires_at = session.expires_at
        
        if session_user_id != user_id:
            return False
        
        ttl = self.cache.calculate_ttl(session_expires_at)
        
        # Blacklist in Redis
        await self.cache.blacklist_session(
            session_id=session_id,
            user_id=user_id,
            reason="user_revoke",
            expires_in_seconds=ttl
        )
        
        await self.cache.invalidate_session_cache(session_id)
        await self.cache.remove_user_session(user_id, session_id)
        
        # Database
        await self.repo.add_to_blacklist(
            token_hash=session_token_hash,
            family_id=session_family,
            user_id=user_id,
            reason="user_revoke",
            expires_at=session_expires_at
        )
        
        await self.repo.revoke_session(session, "user_revoke")
        return True