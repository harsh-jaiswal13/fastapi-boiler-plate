from fastapi import Depends, HTTPException, status
from db.session import get_db as dbSession
from services.user import UserService
from services.auth import AuthService
from services.redis_cache import RedisCacheService
from repositories.user import UserRepository
from repositories.auth  import AuthRepository
from sqlalchemy.ext.asyncio import AsyncSession
from redis import Redis
from utils.token import decode_token, verify_token_type
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from db.redis import get_redis
import redis.asyncio as redis
async def get_redis_cache(
    redis_client: redis.Redis = Depends(get_redis)
) -> RedisCacheService:
    """Get Redis cache service instance"""
    return RedisCacheService(redis_client)

async def get_auth_repo(session: AsyncSession = Depends(dbSession)):
    return AuthRepository(session)

async def get_user_repo(session: AsyncSession = Depends(dbSession)):
    return UserRepository(session)

async def get_user_service(user_repo =  Depends(get_user_repo))->UserService:
    return UserService(user_repository=user_repo)

async def get_auth_service(
    auth_repo: AuthRepository = Depends(get_auth_repo),
    redis_cache: RedisCacheService = Depends(get_redis_cache)
) -> AuthService:
    """Get auth service instance"""
    return AuthService(auth_repo, redis_cache)


# Dependency to get current user from access token
async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(HTTPBearer()),
):
    
    """
    Validate access token and return current user info.
    Used for protected routes.
    """
    token = credentials.credentials
    print("asdfasdf")
    try:
        payload = decode_token(token)
        verify_token_type(payload, "access")
    except HTTPException as e:
        raise e
    
    return {
        "user_id": payload["user_id"],
        "email": payload["email"],
        "session_id": payload["session_id"]
    }

