from pydantic import BaseModel,EmailStr,Field,field_validator
import re
from typing import Optional
class UserRequest(BaseModel):
    password: str = Field(...,min_length=3,max_length=15)
    email: EmailStr
    username: str = Field(...,min_length=3,max_length=50)

    @field_validator("password")
    @classmethod
    def validate(cls, password: str) -> str:
        return strong_password(password)

    @field_validator('email')
    @classmethod
    def normalize_email(cls, v: str) -> str:
        return v.strip().lower()
    
    @field_validator('username')
    @classmethod
    def normalize_username(cls, v: str) -> str:
        return v.strip()
class UserCreateRequest(UserRequest):
    pass

class UserUpdateRequest(BaseModel):

    password: Optional[str] = Field(None,min_length=3,max_length=15)
    email   : Optional[EmailStr]
    username: Optional[str] = Field(None,min_length=3,max_length=50)

    @field_validator("password")
    @classmethod
    def validate(cls, password: str) -> str:
        return strong_password(password)

def strong_password(password: str) -> str:
        if not re.search(r"[A-Z]", password):
            raise ValueError("Password must contain at least one uppercase letter")

        if not re.search(r"[a-z]", password):
            raise ValueError("Password must contain at least one lowercase letter")

        if not re.search(r"[0-9]", password):
            raise ValueError("Password must contain at least one digit")

        if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
            raise ValueError("Password must contain at least one special character")
        return password