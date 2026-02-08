"""
Authentication Repository - Database Operations (SQLAlchemy 2.0 Async)
"""

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, update, delete, and_, func
from datetime import datetime, timezone
from typing import Optional, List
import uuid
from models.user_model import User 
from models.auth_model import UserSession, RefreshTokenBlacklist


class AuthRepository:
    """Repository for session and token management"""
    
    def __init__(self, session: AsyncSession):
        self.session = session
    
    async def get_user_by_email(self, email: str) -> Optional[User]:
        """Get user by email"""
        stmt = select(User).where(User.email == email)
        result = await self.session.execute(stmt)
        return result.scalars().first()
    
    # ========================
    # Session Operations
    # ========================
    
    async def create_session(
        self,
        user_id: int,
        family_id: str,
        token_hash: str,
        device_id: Optional[str],
        device_name: Optional[str],
        user_agent: Optional[str],
        ip_address: Optional[str],
        expires_at: datetime
    ) -> UserSession:
        """Create new user session"""
        session = UserSession(
            id=str(uuid.uuid4()),
            user_id=user_id,
            refresh_token_family=family_id,
            current_refresh_token_hash=token_hash,
            rotation_count=0,
            device_id=device_id,
            device_name=device_name,
            user_agent=user_agent,
            ip_address=ip_address,
            expires_at=expires_at,
            is_active=True
        )
        self.session.add(session)
        await self.session.commit()
        await self.session.refresh(session)
        return session
    
    async def get_session_by_id(self, session_id: str) -> Optional[UserSession]:
        """Get session by ID"""
        stmt = select(UserSession).where(UserSession.id == session_id)
        result = await self.session.execute(stmt)
        return result.scalars().first()
    
    async def get_active_session_by_family(self, family_id: str) -> Optional[UserSession]:
        """Get active session by refresh token family"""
        stmt = select(UserSession).where(
            and_(
                UserSession.refresh_token_family == family_id,
                UserSession.is_active == True
            )
        )
        result = await self.session.execute(stmt)
        return result.scalars().first()
    
    async def get_user_active_sessions(self, user_id: int) -> List[UserSession]:
        """Get all active sessions for a user"""
        stmt = select(UserSession).where(
            and_(
                UserSession.user_id == user_id,
                UserSession.is_active == True
            )
        ).order_by(UserSession.last_activity.desc())
        result = await self.session.execute(stmt)
        return result.scalars().all()
    
    async def update_session_token(
        self,
        session: UserSession,
        new_token_hash: str,
        rotation_count: int
    ) -> UserSession:
        """Update session with new refresh token hash after rotation"""
        session.current_refresh_token_hash = new_token_hash
        session.rotation_count = rotation_count
        session.last_activity = datetime.now(timezone.utc)
        await self.session.commit()
        await self.session.refresh(session)
        return session
    
    async def update_session_activity(self, session: UserSession) -> UserSession:
        """Update last activity timestamp"""
        session.last_activity = datetime.now(timezone.utc)
        await self.session.commit()
        return session
    
    async def revoke_session(
        self,
        session: UserSession,
        reason: str
    ) -> UserSession:
        """Revoke a session"""
        session.is_active = False
        session.revoked_at = datetime.now(timezone.utc)
        session.revocation_reason = reason
        await self.session.commit()
        await self.session.refresh(session)
        return session
    
    async def revoke_user_sessions(
        self,
        user_id: int,
        reason: str,
        exclude_session_id: Optional[str] = None
    ) -> int:
        """
        Revoke all user sessions (optionally excluding current one).
        Returns count of revoked sessions.
        """
        stmt = select(UserSession).where(
            and_(
                UserSession.user_id == user_id,
                UserSession.is_active == True
            )
        )
        
        if exclude_session_id:
            stmt = stmt.where(UserSession.id != exclude_session_id)
        
        result = await self.session.execute(stmt)
        sessions = result.scalars().all()
        count = 0
        
        for session in sessions:
            session.is_active = False
            session.revoked_at = datetime.now(timezone.utc)
            session.revocation_reason = reason
            count += 1
        
        await self.session.commit()
        return count
    
    async def revoke_family_sessions(self, family_id: str, reason: str) -> int:
        """
        Revoke all sessions in a token family (for reuse detection).
        Returns count of revoked sessions.
        """
        stmt = select(UserSession).where(
            and_(
                UserSession.refresh_token_family == family_id,
                UserSession.is_active == True
            )
        )
        result = await self.session.execute(stmt)
        sessions = result.scalars().all()
        
        count = 0
        for session in sessions:
            session.is_active = False
            session.revoked_at = datetime.now(timezone.utc)
            session.revocation_reason = reason
            count += 1
        
        await self.session.commit()
        return count

    # ========================
    # Blacklist Operations
    # ========================
    
    async def add_to_blacklist(
        self,
        token_hash: str,
        family_id: str,
        user_id: int,
        reason: str,
        expires_at: datetime
    ) -> RefreshTokenBlacklist:
        """Add token to blacklist"""
        entry = RefreshTokenBlacklist(
            token_hash=token_hash,
            family_id=family_id,
            user_id=user_id,
            reason=reason,
            expires_at=expires_at
        )
        self.session.add(entry)
        await self.session.commit()
        await self.session.refresh(entry)
        return entry
    
    async def is_token_blacklisted(self, token_hash: str) -> bool:
        """Check if token is in blacklist"""
        stmt = select(RefreshTokenBlacklist).where(
            RefreshTokenBlacklist.token_hash == token_hash
        )
        result = await self.session.execute(stmt)
        entry = result.scalars().first()
        return entry is not None
    
    async def blacklist_user_tokens(
        self,
        user_id: int,
        reason: str,
        expires_at: datetime
    ) -> int:
        """
        Blacklist all active refresh tokens for a user.
        Returns count of blacklisted tokens.
        """
        sessions = await self.get_user_active_sessions(user_id)
        count = 0
        
        for session in sessions:
            await self.add_to_blacklist(
                token_hash=session.current_refresh_token_hash,
                family_id=session.refresh_token_family,
                user_id=user_id,
                reason=reason,
                expires_at=expires_at
            )
            count += 1
        
        return count
    
    async def cleanup_expired_blacklist(self) -> int:
        """Remove expired entries from blacklist (cleanup job)"""
        stmt = delete(RefreshTokenBlacklist).where(
            RefreshTokenBlacklist.expires_at < datetime.now(timezone.utc)
        )
        result = await self.session.execute(stmt)
        await self.session.commit()
        return result.rowcount
    
    async def cleanup_expired_sessions(self) -> int:
        """Remove expired sessions (cleanup job)"""
        stmt = update(UserSession).where(
            and_(
                UserSession.expires_at < datetime.now(timezone.utc),
                UserSession.is_active == True
            )
        ).values(
            is_active=False,
            revoked_at=datetime.now(timezone.utc),
            revocation_reason="expired"
        )
        result = await self.session.execute(stmt)
        await self.session.commit()
        return result.rowcount