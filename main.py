from fastapi import FastAPI
from routes import API_ROUTERS
from core.exception_handlers import register_exception_handlers
from fastapi_pagination import add_pagination
from middlewares import registor_middleware
from routes import registor_api_routes
# Initialize FastAPI with Swagger/OpenAPI documentation
app = FastAPI(
    title="ToDO app",
    version="1.0.0",

    license_info={
        "name": "MIT",
    },
    docs_url="/docs",    # Swagger UI at /docs
    redoc_url="/redoc",  # ReDoc UI at /redoc
    openapi_url="/openapi.json",  # OpenAPI schema at /openapi.json
    # Optional: Add terms of service
    # terms_of_service="https://example.com/terms/",
)

register_exception_handlers(app)
add_pagination(app)
registor_middleware(app)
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
    Health check endpoint for monitoring
    """
    return {
        "status": "healthy",
        "service": "authentication-api"
    }
