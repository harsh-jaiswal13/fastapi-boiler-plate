# main.py
from fastapi import FastAPI
from contextlib import asynccontextmanager
from routes import API_ROUTERS
from core.exception_handlers import register_exception_handlers
from fastapi_pagination import add_pagination
from middlewares import registor_middleware
from routes import registor_api_routes
from db.redis import RedisManager


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Application lifespan - manages startup and shutdown events.
    
    Startup:
        - Initialize Redis connection pool
        - Any other startup tasks
    
    Shutdown:
        - Close Redis connections
        - Cleanup resources
    """
    # ============== STARTUP ==============
    print("🚀 Starting up...")
    
    # Initialize Redis
    try:
        await RedisManager.initialize()
        print("Redis connection established")
    except Exception as e:
        print(f" Redis connection failed: {e}")
        # Decide if you want to fail startup or continue without Redis
        # raise e  # Uncomment to fail startup if Redis is required
    
    print("Application started successfully")
    
    yield  # Application runs here
    
    # ============== SHUTDOWN ==============
    print(" Shutting down...")
    
    # Close Redis
    await RedisManager.close()
    print(" Redis connection closed")
    
    print("Application shutdown complete")


# Initialize FastAPI with Swagger/OpenAPI documentation
app = FastAPI(
    title="ToDO app",
    version="1.0.0",
    license_info={
        "name": "MIT",
    },
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
    lifespan=lifespan,  # Add lifespan handler
)

# Register exception handlers
register_exception_handlers(app)

# Add pagination
add_pagination(app)

# Register middlewares (including AuthMiddleware)
registor_middleware(app)

# Register API routes
registor_api_routes(app)


# Root endpoint
@app.get("/", tags=["Health"])
async def root():
    """
    Root endpoint - API health check
    """
    return {
        "status": "online",
        "message": "Bank-Grade Authentication API",
        "version": "1.0.0",
        "docs": "/docs",
        "redoc": "/redoc"
    }


# Health check endpoint
@app.get("/health", tags=["Health"])
async def health_check():
    """
    Health check endpoint for monitoring.
    Checks Redis connectivity.
    """
    health_status = {
        "status": "healthy",
        "service": "authentication-api",
        "dependencies": {}
    }
    
    # Check Redis health
    try:
        redis_client = RedisManager.get_client()
        await redis_client.ping()
        health_status["dependencies"]["redis"] = {
            "status": "connected",
            "healthy": True
        }
    except Exception as e:
        health_status["dependencies"]["redis"] = {
            "status": "disconnected",
            "healthy": False,
            "error": str(e)
        }
        health_status["status"] = "degraded"
    
    return health_status


# Detailed health check (optional)
@app.get("/health/detailed", tags=["Health"])
async def detailed_health_check():
    """
    Detailed health check with more information.
    """
    import platform
    from datetime import datetime, timezone
    
    health_status = {
        "status": "healthy",
        "service": "authentication-api",
        "version": "1.0.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "system": {
            "python_version": platform.python_version(),
            "platform": platform.system(),
        },
        "dependencies": {}
    }
    
    # Check Redis
    try:
        redis_client = RedisManager.get_client()
        await redis_client.ping()
        
        # Get Redis info
        info = await redis_client.info("server")
        health_status["dependencies"]["redis"] = {
            "status": "connected",
            "healthy": True,
            "version": info.get("redis_version", "unknown"),
        }
    except RuntimeError as e:
        health_status["dependencies"]["redis"] = {
            "status": "not_initialized",
            "healthy": False,
            "error": str(e)
        }
        health_status["status"] = "degraded"
    except Exception as e:
        health_status["dependencies"]["redis"] = {
            "status": "error",
            "healthy": False,
            "error": str(e)
        }
        health_status["status"] = "degraded"
    
    return health_status