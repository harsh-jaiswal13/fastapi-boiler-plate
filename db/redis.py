# app/core/redis.py
from redis import Redis
from typing import Generator
from core.settings import get_settings
settings = get_settings()

class RedisClient:
    """Redis client singleton"""
    _instance: Redis = None
    
    @classmethod
    def get_instance(cls) -> Redis:
        if cls._instance is None:
            cls._instance = Redis(
                host=settings.REDIS_HOST,
                port=settings.REDIS_PORT,
                db=settings.REDIS_DB,
                password=settings.REDIS_PASSWORD if settings.REDIS_PASSWORD else None,
                decode_responses=False,  # Keep as bytes for token storage
                socket_connect_timeout=5,
                socket_timeout=5,
                retry_on_timeout=True,
                health_check_interval=30
            )
        return cls._instance
    
    @classmethod
    def close(cls):
        if cls._instance:
            cls._instance.close()
            cls._instance = None


def get_redis() -> Generator[Redis, None, None]:
    """Dependency to get Redis client"""
    redis = RedisClient.get_instance()
    try:
        yield redis
    finally:
        pass  # Connection pool handles cleanup
