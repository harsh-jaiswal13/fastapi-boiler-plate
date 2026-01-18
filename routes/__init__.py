"""
API route modules export for FastAPI.
Routers are grouped by API version.
"""

# v1 routers
from .v1.auth_routes import auth_router
from .v1.user_routes import user_router
from .v1.task_routes import task_router 
from fastapi import FastAPI

# Group routers by version as tuples (router, prefix, tags)
API_ROUTERS = {
    "v1": [
        (auth_router, "/auth", ["Authentication"]),
        (user_router, "/users", ["Users"]),
        # (task_router, "/task", ["Tasks"]),
     
    ],
    # "v2": [
    #     (some_route, "/farms", ["Farms v2"]),
    # ]
}

def registor_api_routes(app:FastAPI):
    # Register all routers with versioning
    for version, routers in API_ROUTERS.items():
        for router, prefix, tags in routers:
            version_prefix = f"/api/{version}"
            full_prefix = f"{version_prefix}{prefix}"
            app.include_router(router, prefix=full_prefix, tags=tags)

