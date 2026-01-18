from fastapi import Depends, HTTPException, status
from db.session import get_db as dbSession
from services.user import UserService
from services.auth import AuthService
from repositories.user import UserRepository
from repositories.auth  import AuthRepository
from sqlalchemy.ext.asyncio import AsyncSession
from redis import Redis
from utils.token import decode_token, verify_token_type
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials


async def get_auth_repo(session: AsyncSession = Depends(dbSession)):
    return AuthRepository(session)

async def get_user_repo(session: AsyncSession = Depends(dbSession)):
    return UserRepository(session)

async def get_user_service(user_repo =  Depends(get_user_repo))->UserService:
    return UserService(user_repository=user_repo)

async def get_auth_service(auth_repo =  Depends(get_auth_repo))->AuthService:
    return AuthService(auth_repository=auth_repo)



# Dependency to get current user from access token
async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(HTTPBearer()),
    db: AsyncSession = Depends(dbSession)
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
    
    # Optionally verify session is still active
    service = AuthService(db)
    session = service.repo.get_session_by_id(payload["session_id"])
    
    if not session or not session.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session is no longer active"
        )
    
    # Update last activity
    service.repo.update_session_activity(session)
    
    return {
        "user_id": payload["user_id"],
        "email": payload["email"],
        "session_id": payload["session_id"]
    }

