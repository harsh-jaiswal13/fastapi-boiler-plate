# services/user_service.py
from repositories.user import UserRepository
from core.exceptions import AppException
from core.errors import ErrorCode
from core.security import createPasswordHash
from models.user_model import User
from typing import Optional
from fastapi import status
from fastapi_pagination import Page
import logging

logger = logging.getLogger(__name__)


class UserService:
    """
    Clean service layer:
    - Business logic only
    - Returns ORM models or raises exceptions
    - No HTTP response construction
    - No status codes
    """

    def __init__(self, user_repository: UserRepository):
        self.user_repo = user_repository

    async def get_users(self) -> Page:
        """
        Get all users with pagination
        
        Returns:
            Page: Paginated list of users
        """
        return await self.user_repo.getUsers()

    async def get_user(self, user_id: int) -> User:
        """
        Get user by ID
        
        Args:
            user_id: User ID to fetch
            
        Returns:
            User: ORM model
            
        Raises:
            AppException: If user not found
        """
        user = await self.user_repo.getById(user_id)

        if not user:
            raise AppException(
                message="User not found",
                error_code=ErrorCode.USER_NOT_FOUND,
                status_code=status.HTTP_404_NOT_FOUND,
            )

        return user

    async def create_user(self, user_data: dict) -> User:
        """
        Create a new user
        
        Args:
            user_data: Validated user data (from Pydantic, as dict)
            
        Returns:
            User: Created user ORM model
            
        Raises:
            AppException: If validation fails (email/username exists)
        """
        # Validate user creation
        await self._validate_user_creation(user_data)

        # Hash password
        user_data['hashed_password'] = await createPasswordHash(user_data['password'])
        del user_data['password']

        # Create user
        user = await self.user_repo.createUser(user_data)
        
        logger.info(f"User created successfully: {user.email}")
        
        return user

    async def update_user(self, user_id: int, user_data: dict) -> User:
        """
        Update user
        
        Args:
            user_id: User ID to update
            user_data: Data to update (from Pydantic, as dict)
            
        Returns:
            User: Updated user ORM model
            
        Raises:
            AppException: If validation fails
        """
        # Validate user update
        await self._validate_user_update(user_id, user_data)

        # Hash password if provided
        if user_data.get('password'):
            user_data['hashed_password'] = await createPasswordHash(user_data['password'])
            del user_data['password']

        # Update user
        user = await self.user_repo.updateUser(user_id, user_data)
        
        logger.info(f"User updated successfully: {user.email}")
        
        return user

    async def delete_user(self, user_id: int) -> bool:
        """
        Delete user
        
        Args:
            user_id: User ID to delete
            
        Returns:
            bool: True if deleted
            
        Raises:
            AppException: If user not found
        """
        # Check if user exists
        user = await self.user_repo.getById(user_id)
        if not user:
            raise AppException(
                message="User not found",
                error_code=ErrorCode.USER_NOT_FOUND,
                status_code=status.HTTP_404_NOT_FOUND,
            )

        await self.user_repo.deleteUser(user_id)
        
        logger.info(f"User deleted successfully: ID {user_id}")
        
        return True

    # Private validation methods
    async def _validate_user_creation(self, user_data: dict) -> None:
        """
        Validate user creation
        
        Raises:
            AppException: If validation fails with field-level errors
        """
        errors = []

        # Check email uniqueness
        if await self.user_repo.getByMail(user_data['email']):
            errors.append({
                "field": "email",
                "message": "Email already exists"
            })

        # Check username uniqueness
        if await self.user_repo.getByUsername(user_data['username']):
            errors.append({
                "field": "username",
                "message": "Username already exists"
            })

        if errors:
            raise AppException(
                message="Validation failed",
                error_code=ErrorCode.VALIDATION_ERROR,
                status_code=status.HTTP_400_BAD_REQUEST,
                errors=errors,
            )

    async def _validate_user_update(self, user_id: int, user_data: dict) -> None:
        """
        Validate user update
        
        Raises:
            AppException: If validation fails with field-level errors
        """
        errors = []

        # Check if user exists
        user = await self.user_repo.getById(user_id)
        if not user:
            raise AppException(
                message="User not found",
                error_code=ErrorCode.USER_NOT_FOUND,
                status_code=status.HTTP_404_NOT_FOUND,
            )

        # Check email uniqueness (if email is being updated)
        if user_data.get('email'):
            existing_user = await self.user_repo.getByMail(user_data['email'])
            if existing_user and existing_user.id != user_id:
                errors.append({
                    "field": "email",
                    "message": "Email already registered with another user"
                })

        # Check username uniqueness (if username is being updated)
        if user_data.get('username'):
            existing_user = await self.user_repo.getByUsername(user_data['username'])
            if existing_user and existing_user.id != user_id:
                errors.append({
                    "field": "username",
                    "message": "Username already registered with another user"
                })

        if errors:
            raise AppException(
                message="Validation failed",
                error_code=ErrorCode.VALIDATION_ERROR,
                status_code=status.HTTP_400_BAD_REQUEST,
                errors=errors,
            )