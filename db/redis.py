# core/redis.py
"""
Redis Connection Manager
"""
import redis.asyncio as redis
from typing import Optional
from contextlib import asynccontextmanager
from core.settings import get_settings

settings = get_settings()


class RedisManager:
    """Manages Redis connection pool"""
    
    _pool: Optional[redis.ConnectionPool] = None
    _client: Optional[redis.Redis] = None
    
    @classmethod
    async def initialize(cls) -> None:
        """Initialize Redis connection pool"""
        if cls._pool is None:
            cls._pool = redis.ConnectionPool.from_url(
                settings.REDIS_URL,
                password=settings.REDIS_PASSWORD,
                db=settings.REDIS_DB,
                max_connections=settings.REDIS_MAX_CONNECTIONS,
                decode_responses=True  # Return strings instead of bytes
            )
            cls._client = redis.Redis(connection_pool=cls._pool)
            
            # Test connection
            try:
                await cls._client.ping()
                print(" Redis connection established")
            except redis.ConnectionError as e:
                print(f" Redis connection failed: {e}")
                raise
    
    @classmethod
    async def close(cls) -> None:
        """Close Redis connection pool"""
        if cls._client:
            await cls._client.close()
            cls._client = None
        if cls._pool:
            await cls._pool.disconnect()
            cls._pool = None
        print("Redis connection closed")
    
    @classmethod
    def get_client(cls) -> redis.Redis:
        """Get Redis client instance"""
        if cls._client is None:
            raise RuntimeError("Redis not initialized. Call RedisManager.initialize() first")
        return cls._client


# Dependency for FastAPI
async def get_redis() -> redis.Redis:
    """FastAPI dependency to get Redis client"""
    return RedisManager.get_client()


@asynccontextmanager
async def redis_lifespan():
    """Context manager for Redis lifecycle"""
    await RedisManager.initialize()
    try:
        yield
    finally:
        await RedisManager.close()