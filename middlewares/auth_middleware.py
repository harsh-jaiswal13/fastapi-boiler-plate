"""
Authentication & Security Middleware
"""

# middleware/auth_middleware.py
"""
Authentication Middleware - Validates tokens and checks blacklists
"""
from fastapi import Request, HTTPException, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response
from typing import Optional, List, Callable
from datetime import datetime, timezone
import redis.asyncio as redis

from db.redis import RedisManager
from services.redis_cache import RedisCacheService
from utils.token import (
    decode_token,
    verify_token_type,
    extract_token_from_header,
    hash_token
)


class AuthMiddleware(BaseHTTPMiddleware):
    """
    Middleware to validate access tokens and check blacklists via Redis.
    
    Checks in order:
    1. Token validity (signature, expiration)
    2. Token not individually blacklisted
    3. Session not blacklisted
    4. User not globally blacklisted (logout all)
    5. Token family not blacklisted (reuse detection)
    """
    
    def __init__(
        self,
        app,
        exclude_paths: Optional[List[str]] = None,
        exclude_prefixes: Optional[List[str]] = None,
    ):
        super().__init__(app)
        self.exclude_paths = exclude_paths or [
            "/",
            "/docs",
            "/redoc",
            "/openapi.json",
            "/health",
            "/api/v1/auth/login",
            "/api/v1/auth/register",
            "/api/v1/auth/refresh",
            "/api/v1/auth/forgot-password",
            "/api/v1/users/register"
        ]
        self.exclude_prefixes = exclude_prefixes or [
            "/static",
            "/public",
        ]
    
    def _should_skip_auth(self, path: str) -> bool:
        """Check if path should skip authentication"""
        # Exact match
        if path in self.exclude_paths:
            return True
        
        # Prefix match
        for prefix in self.exclude_prefixes:
            if path.startswith(prefix):
                return True
        
        return False
    
    async def dispatch(
        self,
        request: Request,
        call_next: RequestResponseEndpoint
    ) -> Response:
        """Process the request"""
        
        # Skip authentication for excluded paths
        if self._should_skip_auth(request.url.path):
            return await call_next(request)
        
        # Get Authorization header
        auth_header = request.headers.get("Authorization")
        
        if not auth_header:
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={"detail": "Authorization header missing"},
                headers={"WWW-Authenticate": "Bearer"}
            )
        
        try:
            # Extract token
            token = extract_token_from_header(auth_header)
            
            # Decode and validate token
            payload = decode_token(token)
            verify_token_type(payload, "access")
            
            # Get Redis client
            redis_client = RedisManager.get_client()
            cache_service = RedisCacheService(redis_client)
            
            # Check all blacklist levels
            is_blacklisted, reason = await self._check_blacklists(
                cache_service=cache_service,
                token=token,
                payload=payload
            )
            
            if is_blacklisted:
                return JSONResponse(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    content={"detail": f"Token invalid: {reason}"},
                    headers={"WWW-Authenticate": "Bearer"}
                )
            
            # Attach user info to request state for use in endpoints
            request.state.user_id = payload["user_id"]
            request.state.email = payload.get("email")
            request.state.session_id = payload["session_id"]
            request.state.token_payload = payload
            
            # Continue with request
            response = await call_next(request)
            return response
            
        except HTTPException as e:
            return JSONResponse(
                status_code=e.status_code,
                content={"detail": e.detail},
                headers=e.headers
            )
        except Exception as e:
            return JSONResponse(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                content={"detail": f"Authentication error: {str(e)}"}
            )
    
    async def _check_blacklists(
        self,
        cache_service: RedisCacheService,
        token: str,
        payload: dict
    ) -> tuple[bool, str]:
        """
        Check all blacklist levels.
        
        Returns: (is_blacklisted, reason)
        """
        token_hash = hash_token(token)
        user_id = payload["user_id"]
        session_id = payload["session_id"]
        
        # Parse token issued at time
        iat = payload.get("iat")
        if isinstance(iat, (int, float)):
            token_issued_at = datetime.fromtimestamp(iat, tz=timezone.utc)
        else:
            token_issued_at = datetime.now(timezone.utc)
        
        # 1. Check if individual token is blacklisted
        if await cache_service.is_token_blacklisted(token_hash):
            return True, "Token has been revoked"
        
        # 2. Check if session is blacklisted
        if await cache_service.is_session_blacklisted(session_id):
            return True, "Session has been revoked"
        
        # 3. Check if user has global blacklist (logout all devices)
        if await cache_service.is_user_token_blacklisted(user_id, token_issued_at):
            return True, "All sessions have been revoked"
        
        # 4. Check if token family is blacklisted (for refresh tokens with family_id)
        family_id = payload.get("family_id")
        if family_id and await cache_service.is_family_blacklisted(family_id):
            return True, "Token family has been revoked"
        
        return False, ""


class OptionalAuthMiddleware(BaseHTTPMiddleware):
    """
    Middleware that optionally validates tokens.
    If token is present and valid, attaches user info.
    If no token or invalid, continues without user info.
    """
    
    async def dispatch(
        self,
        request: Request,
        call_next: RequestResponseEndpoint
    ) -> Response:
        
        auth_header = request.headers.get("Authorization")
        
        # Initialize as anonymous
        request.state.user_id = None
        request.state.email = None
        request.state.session_id = None
        request.state.is_authenticated = False
        
        if auth_header:
            try:
                token = extract_token_from_header(auth_header)
                payload = decode_token(token)
                verify_token_type(payload, "access")
                
                # Get Redis client and check blacklist
                redis_client = RedisManager.get_client()
                cache_service = RedisCacheService(redis_client)
                
                is_blacklisted, _ = await self._check_blacklists(
                    cache_service, token, payload
                )
                
                if not is_blacklisted:
                    request.state.user_id = payload["user_id"]
                    request.state.email = payload.get("email")
                    request.state.session_id = payload["session_id"]
                    request.state.is_authenticated = True
                    
            except Exception:
                # Token invalid, continue as anonymous
                pass
        
        return await call_next(request)
    
    async def _check_blacklists(self, cache_service, token, payload):
        """Same as AuthMiddleware._check_blacklists"""
        # ... (same implementation)
        pass


