from sqlalchemy.ext.asyncio import AsyncSession
from models.user_model import User
from sqlalchemy import select
from typing import Optional
from fastapi import HTTPException

from fastapi_pagination.ext.sqlalchemy import paginate
from fastapi_pagination import Page
class UserRepository():
    def __init__(self, session: AsyncSession):
        self.session = session

    async def createUser(self,user:dict)->User:
        try:
            user = User(**user)
            self.session.add(user)
            await self.session.commit()
            await self.session.refresh(user)
            return user
        
        except Exception as e:
            self.session.rollback()
            raise e

    async def getByMail(self,email:str) -> Optional[User]:
        try:
            result = await self.session.execute(
                select(User).where(User.email == email)
            )
            return result.scalars().first()
        except Exception as e:
            raise e 

    async def getByUsername(self, username:str) -> Optional[User]:
        try:
            result = await self.session.execute(
                select(User).where(User.username == username)
            )
            return result.scalars().first()
        except Exception as e:
            raise e 

    async def getById(self,id:int) -> User:
        try:
            result = await self.session.execute(
                select(User).where(
                    User.id == id, 
                )
            )
            return result.scalars().first()
        except Exception as e:
            raise e 

    async def getUsers(self) -> Page[User]:
        """Get all users with pagination"""
        try:
            query = select(User).order_by(User.id)
            return await paginate(self.session, query)
        except Exception as e:
            raise e

    async def updateUser(self, user_id: int, user_data: dict) -> User:
        try:
            user = await self.session.get(User, user_id)
            for key, value in user_data.items():
                setattr(user, key, value)

            await self.session.commit()
            await self.session.refresh(user)
            return user

        except Exception as e:
            await self.session.rollback()
            raise e

    async def deleteUser(self, user_id: int) -> None:
        try:
            user = await self.session.get(User, user_id)
            if user:
                await self.session.delete(user)
                await self.session.delete(user)
                await self.session.commit()
                return 
            raise HTTPException(status_code=404, detail="User not found")
        except Exception as e:
            await self.session.rollback()
            raise e