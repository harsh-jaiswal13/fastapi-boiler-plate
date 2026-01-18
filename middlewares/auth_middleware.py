"""
Authentication & Security Middleware
"""

from fastapi import Request, HTTPException, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
from typing import Callable
import time
import logging
from utils.token import decode_token, verify_token_type
from core.responses import ErrorResponse
logger = logging.getLogger(__name__)

class AuthenticationMiddleware(BaseHTTPMiddleware):
    """
    Enforces authentication and tracks activity.
    This WILL block invalid requests.
    """
    
    PROTECTED_PATHS = ["/api/"]
    SKIP_PATHS = ["/api/v1/auth/login", "/api/v1/auth/refresh", "/docs", "/openapi.json"]
    
    async def dispatch(self, request: Request, call_next: Callable):
        path = request.url.path
        is_protected = any(path.startswith(p) for p in self.PROTECTED_PATHS)
        should_skip = any(path.startswith(p) for p in self.SKIP_PATHS)
        
        # If not protected, allow through
        if not is_protected or should_skip:
            return await call_next(request)
        
        # Extract token
        auth_header = request.headers.get("Authorization")
        print(auth_header)
        if not auth_header:
            return JSONResponse(
                status_code=401,
                content=ErrorResponse(
                    success=False,
                    message="Authentication required",
                    errorCode="NO_TOKEN",
                ).model_dump(),
            )
        
        if not auth_header.startswith("Bearer "):
            return JSONResponse(
                status_code=401,
                content=ErrorResponse(
                    success=False,
                    message="Invalid authentication format",
                    errorCode="INVALID_AUTH_FORMAT",
                ).model_dump(),
            )
        
        token = auth_header.split(" ")[1]
        
        try:
            payload = decode_token(token)
            verify_token_type(payload, "access")
            
            # Store user info in request state
            request.state.session_id = payload.get("session_id")
            request.state.user_id = payload.get("user_id")
            request.state.user = payload
            
            # Update session activity (background task)
            # await update_session_activity(payload.get("session_id"))
            
        except HTTPException as e:
            return JSONResponse(
                status_code=e.status_code,
                content=ErrorResponse(
                    success=False,
                    message=e.detail,
                    errorCode=getattr(e, 'error_code', 'AUTH_ERROR'),
                ).model_dump(),
            )

        except Exception as e:
            return JSONResponse(
                status_code=401,
                content=ErrorResponse(
                    success=False,
                    message="Invalid or expired token",
                    errorCode="INVALID_TOKEN",
                ).model_dump(),
            )
   
        # Token valid, proceed
        return await call_next(request)
    
class SessionActivityMiddleware(BaseHTTPMiddleware):
    """
    Silently track session activity - doesn't enforce authentication.
    Use this WITH a separate authentication middleware.
    """
    
    PROTECTED_PATHS = ["/api/"]
    SKIP_PATHS = ["/api/v1/auth/login", "/api/v1/auth/refresh"]
    
    async def dispatch(self, request: Request, call_next: Callable):
        path = request.url.path
        is_protected = any(path.startswith(p) for p in self.PROTECTED_PATHS)
        should_skip = any(path.startswith(p) for p in self.SKIP_PATHS)
        
        print(is_protected)
        if is_protected and not should_skip:
            auth_header = request.headers.get("Authorization")
            if auth_header and auth_header.startswith("Bearer "):
                token = auth_header.split(" ")[1]
                
                try:
                    payload = decode_token(token)
                    
                    if payload.get("type") == "access":
                        # Just store session info for activity tracking
                        request.state.session_id = payload.get("session_id")
                        request.state.user_id = payload.get("user_id")
                        
                        # Update activity in background (async task)
                        # await update_session_activity(payload.get("session_id"))
                        
                except Exception:
                    # Silently ignore - let auth middleware handle it
                    pass
        
        # Always continue to next middleware/route
        return await call_next(request)
    










# # ========================================
# # Request Logging Middleware
# # ========================================

# class RequestLoggingMiddleware(BaseHTTPMiddleware):
#     """
#     Log all incoming requests with timing information.
    
#     Useful for:
#     - Debugging
#     - Performance monitoring
#     - Security auditing
#     """
    
#     async def dispatch(self, request: Request, call_next: Callable):
#         start_time = time.time()
        
#         # Log request
#         logger.info(
#             f"Request: {request.method} {request.url.path} "
#             f"from {request.client.host if request.client else 'unknown'}"
#         )
        
#         # Process request
#         response = await call_next(request)
        
#         # Calculate duration
#         duration = time.time() - start_time
        
#         # Log response
#         logger.info(
#             f"Response: {response.status_code} "
#             f"for {request.method} {request.url.path} "
#             f"({duration:.3f}s)"
#         )
        
#         # Add timing header
#         response.headers["X-Process-Time"] = str(duration)
        
#         return response

# # ========================================
# # Rate Limiting Middleware
# # ========================================

# class RateLimitMiddleware(BaseHTTPMiddleware):
#     """
#     Simple in-memory rate limiting.
    
#     For production, use Redis-based rate limiting like:
#     - slowapi
#     - fastapi-limiter
#     """
    
#     def __init__(self, app, calls: int = 100, period: int = 60):
#         super().__init__(app)
#         self.calls = calls  # Number of calls
#         self.period = period  # Time period in seconds
#         self.clients = {}  # {ip: [(timestamp, count)]}
    
#     async def dispatch(self, request: Request, call_next: Callable):
#         client_ip = request.client.host if request.client else "unknown"
#         current_time = time.time()
        
#         # Clean old entries
#         if client_ip in self.clients:
#             self.clients[client_ip] = [
#                 (ts, count) for ts, count in self.clients[client_ip]
#                 if current_time - ts < self.period
#             ]
        
#         # Count requests
#         if client_ip not in self.clients:
#             self.clients[client_ip] = []
        
#         # Calculate total requests in period
#         total_requests = sum(count for _, count in self.clients[client_ip])
        
#         if total_requests >= self.calls:
#             return JSONResponse(
#                 status_code=status.HTTP_429_TOO_MANY_REQUESTS,
#                 content={
#                     "error": "rate_limit_exceeded",
#                     "detail": f"Maximum {self.calls} requests per {self.period} seconds"
#                 }
#             )
        
#         # Add current request
#         self.clients[client_ip].append((current_time, 1))
        
#         # Process request
#         response = await call_next(request)
        
#         # Add rate limit headers
#         response.headers["X-RateLimit-Limit"] = str(self.calls)
#         response.headers["X-RateLimit-Remaining"] = str(self.calls - total_requests - 1)
#         response.headers["X-RateLimit-Reset"] = str(int(current_time + self.period))
        
#         return response


# # ========================================
# # Security Headers Middleware
# # ========================================

# class SecurityHeadersMiddleware(BaseHTTPMiddleware):
#     """
#     Add security headers to all responses.
    
#     Headers added:
#     - X-Content-Type-Options: nosniff
#     - X-Frame-Options: DENY
#     - X-XSS-Protection: 1; mode=block
#     - Strict-Transport-Security: max-age=31536000
#     """
    
#     async def dispatch(self, request: Request, call_next: Callable):
#         response = await call_next(request)
        
#         # Security headers
#         response.headers["X-Content-Type-Options"] = "nosniff"
#         response.headers["X-Frame-Options"] = "DENY"
#         response.headers["X-XSS-Protection"] = "1; mode=block"
#         response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
#         response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        
#         # Remove server header (security through obscurity)
#         if "server" in response.headers:
#             del response.headers["server"]
        
#         return response


# # ========================================
# # Error Handler Middleware
# # ========================================

# class ErrorHandlerMiddleware(BaseHTTPMiddleware):
#     """
#     Catch all unhandled exceptions and return consistent error format.
#     """
    
#     async def dispatch(self, request: Request, call_next: Callable):
#         try:
#             response = await call_next(request)
#             return response
        
#         except HTTPException as e:
#             # FastAPI HTTPExceptions are already handled
#             raise
        
#         except Exception as e:
#             # Log the error
#             logger.error(
#                 f"Unhandled exception in {request.method} {request.url.path}: {str(e)}",
#                 exc_info=True
#             )
            
#             # Return generic error (don't expose internals)
#             return JSONResponse(
#                 status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
#                 content={
#                     "error": "internal_server_error",
#                     "detail": "An unexpected error occurred"
#                 }
#             )


# # ========================================
# # CORS Preflight Cache Middleware
# # ========================================

# class CORSPreflightCacheMiddleware(BaseHTTPMiddleware):
#     """
#     Add caching headers to CORS preflight requests.
#     Reduces number of OPTIONS requests.
#     """
    
#     async def dispatch(self, request: Request, call_next: Callable):
#         if request.method == "OPTIONS":
#             response = await call_next(request)
#             # Cache preflight for 24 hours
#             response.headers["Access-Control-Max-Age"] = "86400"
#             return response
        
#         return await call_next(request)


# # ========================================
# # IP Whitelist Middleware (Optional)
# # ========================================

# class IPWhitelistMiddleware(BaseHTTPMiddleware):
#     """
#     Restrict access to specific IP addresses.
    
#     Use for admin endpoints or staging environments.
#     """
    
#     def __init__(self, app, allowed_ips: list[str]):
#         super().__init__(app)
#         self.allowed_ips = allowed_ips
    
#     async def dispatch(self, request: Request, call_next: Callable):
#         client_ip = request.client.host if request.client else None
        
#         if client_ip not in self.allowed_ips:
#             return JSONResponse(
#                 status_code=status.HTTP_403_FORBIDDEN,
#                 content={
#                     "error": "forbidden",
#                     "detail": "Access denied from your IP address"
#                 }
#             )
        
#         return await call_next(request)


# # ========================================
# # Request ID Middleware
# # ========================================

# class RequestIDMiddleware(BaseHTTPMiddleware):
    """
    Add unique request ID to each request for tracing.
    """
    
    async def dispatch(self, request: Request, call_next: Callable):
        import uuid
        request_id = str(uuid.uuid4())
        
        # Add to request state
        request.state.request_id = request_id
        
        # Process request
        response = await call_next(request)
        
        # Add to response headers
        response.headers["X-Request-ID"] = request_id
        
        return response