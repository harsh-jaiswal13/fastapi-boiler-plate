from fastapi import FastAPI
from middlewares.auth_middleware import *
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware

def registor_middleware(app:FastAPI):
    # app.add_middleware(RequestIDMiddleware)

    # 2. Error Handler (catch all exceptions)
    # app.add_middleware(ErrorHandlerMiddleware)

    # 3. Security Headers
    # app.add_middleware(SecurityHeadersMiddleware)

    # 4. Rate Limiting (100 requests per minute per IP)
    # app.add_middleware(RateLimitMiddleware, calls=100, period=60)

    # 5. CORS (must be before other middleware that modify responses)
    # app.add_middleware(
    #     CORSMiddleware,
    #     allow_origins=[
    #         "http://localhost:3000",  # React dev server
    #         "http://localhost:8080",  # Vue dev server
    #         "https://yourdomain.com", # Production frontend
    #         # Add your frontend URLs
    #     ],
    #     allow_credentials=True,
    #     allow_methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"],
    #     allow_headers=["*"],
    #     expose_headers=["X-Request-ID", "X-Process-Time", "X-RateLimit-Limit"],
    # )

    # 6. CORS Preflight Cache
    # app.add_middleware(CORSPreflightCacheMiddleware)

    # 7. Trusted Host (security - prevent host header attacks)
    # Uncomment in production:
    # app.add_middleware(
    #     TrustedHostMiddleware,
    #     allowed_hosts=["yourdomain.com", "*.yourdomain.com"]
    # )

    # 8. GZip Compression (reduce response size)
    # app.add_middleware(GZipMiddleware, minimum_size=1000)

    # 9. Session Activity Tracking
    app.add_middleware(AuthenticationMiddleware)

    app.add_middleware(SessionActivityMiddleware)

    # 10. Request Logging (last - log everything)
    # app.add_middleware(RequestLoggingMiddleware)

    # Optional: IP Whitelist for admin routes
    # app.add_middleware(
    #     IPWhitelistMiddleware,
    #     allowed_ips=["127.0.0.1", "192.168.1.0/24"]
    # )

