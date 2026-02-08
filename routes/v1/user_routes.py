# routes/user_routes.py
from fastapi import APIRouter, Depends, status
from schemas.request.user import UserCreateRequest, UserUpdateRequest
from schemas.response.user import UserCreateResponse
from core.responses import SuccessResponse
from fastapi_pagination import Page
from routes.dependencies import get_user_service
from services.user import UserService
from fastapi.security import HTTPBearer

security = HTTPBearer()
user_router = APIRouter()


@user_router.post("/register",response_model=SuccessResponse[UserCreateResponse],status_code=status.HTTP_201_CREATED)
async def create_user(
    data: UserCreateRequest,
    user_service: UserService = Depends(get_user_service)
):
    """
    Create a new user
    - Validates request with Pydantic
    - Calls service layer
    - Converts ORM to Pydantic response
    - Returns HTTP response
    """
    # Service returns ORM model or raises AppException
    user = await user_service.create_user(data.model_dump())

    # Convert ORM to Pydantic response
    user_response = UserCreateResponse.model_validate(user)

    return SuccessResponse(
        message="User created successfully",
        data=user_response
    )


@user_router.get(
    "",
    response_model=Page[UserCreateResponse],
    dependencies=[Depends(security)]
)
async def get_users(
    user_service: UserService = Depends(get_user_service)
):
    """
    Get all users with pagination
    
    Returns paginated list of users
    """
    return await user_service.get_users()


@user_router.get(
    "/{user_id}",
    response_model=SuccessResponse[UserCreateResponse],
    dependencies=[Depends(security)]
)
async def get_user(
    user_id: int,
    user_service: UserService = Depends(get_user_service)
):
    """Get user by ID"""
    # Service returns ORM model or raises AppException
    user = await user_service.get_user(user_id)

    # Convert ORM to Pydantic response
    user_response = UserCreateResponse.model_validate(user)

    return SuccessResponse(
        message="User fetched successfully",
        data=user_response
    )


@user_router.put(
    "/{user_id}",
    response_model=SuccessResponse[UserCreateResponse],
    dependencies=[Depends(security)]
)
async def update_user(
    user_id: int,
    data: UserUpdateRequest,
    user_service: UserService = Depends(get_user_service)
):
    """Update user"""
    # Only send fields that were actually provided
    update_data = data.model_dump(exclude_unset=True)

    # Service returns ORM model or raises AppException
    user = await user_service.update_user(user_id, update_data)

    # Convert ORM to Pydantic response
    user_response = UserCreateResponse.model_validate(user)

    return SuccessResponse(
        message="User updated successfully",
        data=user_response
    )


@user_router.delete(
    "/{user_id}",
    response_model=SuccessResponse[None],
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(security)]
)
async def delete_user(
    user_id: int,
    user_service: UserService = Depends(get_user_service),
    dependencies=[Depends(security)]
):
    """Delete user"""
    # Service returns True or raises AppException
    await user_service.delete_user(user_id)

    return SuccessResponse(
        message="User deleted successfully",
        data=None
    )