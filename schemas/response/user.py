import ast
from datetime import datetime
from typing import Dict, List, Optional, Union

from pydantic import BaseModel, ConfigDict, EmailStr, Field, RootModel, field_validator

class BaseResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True, arbitrary_types_allowed=True)

class UserResponse(BaseResponse):
    id: int
    username: str
    email: EmailStr
    is_active : bool

class UserCreateResponse(UserResponse):
    pass