# services/redis_cache.py
"""
Redis Cache Service for Session/Token Blacklisting
"""
import redis.asyncio as redis
from typing import Optional, Set, Dict, Any
from datetime import datetime, timezone, timedelta
import json
from core.settings import get_settings

settings = get_settings()


class RedisCacheService:
    """Service for Redis caching operations - focused on auth blacklisting"""
    
    # Key prefixes
    BLACKLIST_TOKEN = f"{settings.BLACKLIST_PREFIX}token:"      # Individual token blacklist
    BLACKLIST_SESSION = f"{settings.BLACKLIST_PREFIX}session:"  # Session blacklist
    BLACKLIST_USER = f"{settings.BLACKLIST_PREFIX}user:"        # User-wide blacklist
    BLACKLIST_FAMILY = f"{settings.BLACKLIST_PREFIX}family:"    # Token family blacklist
    
    SESSION_DATA = f"{settings.SESSION_PREFIX}"                  # Session data cache
    USER_SESSIONS = f"{settings.USER_SESSIONS_PREFIX}"           # User's active sessions set
    
    def __init__(self, redis_client: redis.Redis):
        self.redis = redis_client
    
    # ========================
    # Token Blacklist Operations
    # ========================
    
    async def blacklist_token(
        self,
        token_hash: str,
        user_id: int,
        reason: str,
        expires_in_seconds: int
    ) -> bool:
        """
        Add a token hash to blacklist.
        
        Args:
            token_hash: SHA-256 hash of the token
            user_id: User who owns the token
            reason: Why token was blacklisted (logout, revoke, reuse, etc.)
            expires_in_seconds: TTL for the blacklist entry
        """
        key = f"{self.BLACKLIST_TOKEN}{token_hash}"
        value = json.dumps({
            "user_id": user_id,
            "reason": reason,
            "blacklisted_at": datetime.now(timezone.utc).isoformat()
        })
        
        await self.redis.setex(key, expires_in_seconds, value)
        return True
    
    async def is_token_blacklisted(self, token_hash: str) -> bool:
        """Check if a token hash is blacklisted"""
        key = f"{self.BLACKLIST_TOKEN}{token_hash}"
        return await self.redis.exists(key) > 0
    
    async def get_token_blacklist_info(self, token_hash: str) -> Optional[Dict[str, Any]]:
        """Get blacklist info for a token"""
        key = f"{self.BLACKLIST_TOKEN}{token_hash}"
        data = await self.redis.get(key)
        if data:
            return json.loads(data)
        return None
    
    # ========================
    # Session Blacklist Operations
    # ========================
    
    async def blacklist_session(
        self,
        session_id: str,
        user_id: int,
        reason: str,
        expires_in_seconds: int
    ) -> bool:
        """
        Add a session to blacklist.
        All tokens associated with this session become invalid.
        """
        key = f"{self.BLACKLIST_SESSION}{session_id}"
        value = json.dumps({
            "user_id": user_id,
            "reason": reason,
            "blacklisted_at": datetime.now(timezone.utc).isoformat()
        })
        
        await self.redis.setex(key, expires_in_seconds, value)
        return True
    
    async def is_session_blacklisted(self, session_id: str) -> bool:
        """Check if a session is blacklisted"""
        key = f"{self.BLACKLIST_SESSION}{session_id}"
        return await self.redis.exists(key) > 0
    
    # ========================
    # User-wide Blacklist (Logout All)
    # ========================
    
    async def blacklist_user(
        self,
        user_id: int,
        reason: str,
        blacklist_before: datetime,
        expires_in_seconds: int
    ) -> bool:
        """
        Blacklist all tokens for a user issued before a certain time.
        Useful for "logout from all devices" or password change.
        """
        key = f"{self.BLACKLIST_USER}{user_id}"
        value = json.dumps({
            "blacklist_before": blacklist_before.isoformat(),
            "reason": reason,
            "blacklisted_at": datetime.now(timezone.utc).isoformat()
        })
        
        await self.redis.setex(key, expires_in_seconds, value)
        return True
    
    async def is_user_token_blacklisted(
        self,
        user_id: int,
        token_issued_at: datetime
    ) -> bool:
        """
        Check if a user's token should be considered blacklisted.
        Returns True if token was issued before the blacklist timestamp.
        """
        key = f"{self.BLACKLIST_USER}{user_id}"
        data = await self.redis.get(key)
        
        if not data:
            return False
        
        info = json.loads(data)
        blacklist_before = datetime.fromisoformat(info["blacklist_before"])
        
        # If token was issued before the blacklist time, it's invalid
        return token_issued_at < blacklist_before
    
    async def get_user_blacklist_info(self, user_id: int) -> Optional[Dict[str, Any]]:
        """Get user blacklist info"""
        key = f"{self.BLACKLIST_USER}{user_id}"
        data = await self.redis.get(key)
        if data:
            return json.loads(data)
        return None
    
    # ========================
    # Token Family Blacklist (Reuse Detection)
    # ========================
    
    async def blacklist_token_family(
        self,
        family_id: str,
        user_id: int,
        reason: str,
        expires_in_seconds: int
    ) -> bool:
        """
        Blacklist entire token family (for reuse detection).
        """
        key = f"{self.BLACKLIST_FAMILY}{family_id}"
        value = json.dumps({
            "user_id": user_id,
            "reason": reason,
            "blacklisted_at": datetime.now(timezone.utc).isoformat()
        })
        
        await self.redis.setex(key, expires_in_seconds, value)
        return True
    
    async def is_family_blacklisted(self, family_id: str) -> bool:
        """Check if a token family is blacklisted"""
        key = f"{self.BLACKLIST_FAMILY}{family_id}"
        return await self.redis.exists(key) > 0
    
    # ========================
    # Session Data Cache (Optional - for faster lookups)
    # ========================
    
    async def cache_session(
        self,
        session_id: str,
        session_data: Dict[str, Any],
        expires_in_seconds: int
    ) -> bool:
        """Cache session data for faster lookups"""
        key = f"{self.SESSION_DATA}{session_id}"
        await self.redis.setex(key, expires_in_seconds, json.dumps(session_data))
        return True
    
    async def get_cached_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        """Get cached session data"""
        key = f"{self.SESSION_DATA}{session_id}"
        data = await self.redis.get(key)
        if data:
            return json.loads(data)
        return None
    
    async def invalidate_session_cache(self, session_id: str) -> bool:
        """Remove session from cache"""
        key = f"{self.SESSION_DATA}{session_id}"
        await self.redis.delete(key)
        return True
    
    # ========================
    # User Sessions Set (Track active sessions)
    # ========================
    
    async def add_user_session(self, user_id: int, session_id: str) -> bool:
        """Add session to user's active sessions set"""
        key = f"{self.USER_SESSIONS}{user_id}"
        await self.redis.sadd(key, session_id)
        return True
    
    async def remove_user_session(self, user_id: int, session_id: str) -> bool:
        """Remove session from user's active sessions set"""
        key = f"{self.USER_SESSIONS}{user_id}"
        await self.redis.srem(key, session_id)
        return True
    
    async def get_user_sessions(self, user_id: int) -> Set[str]:
        """Get all active session IDs for a user"""
        key = f"{self.USER_SESSIONS}{user_id}"
        sessions = await self.redis.smembers(key)
        return sessions or set()
    
    async def clear_user_sessions(self, user_id: int) -> bool:
        """Clear all sessions for a user from cache"""
        key = f"{self.USER_SESSIONS}{user_id}"
        await self.redis.delete(key)
        return True
    
    # ========================
    # Utility Methods
    # ========================
    
    async def health_check(self) -> bool:
        """Check Redis connection health"""
        try:
            await self.redis.ping()
            return True
        except Exception:
            return False
    
    @staticmethod
    def calculate_ttl(expires_at: datetime) -> int:
        """Calculate TTL in seconds from expiration datetime"""
        now = datetime.now(timezone.utc)
        delta = expires_at - now
        return max(int(delta.total_seconds()), 0)


# Dependency
def get_redis_cache(redis_client: redis.Redis) -> RedisCacheService:
    return RedisCacheService(redis_client)