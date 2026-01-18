# core/responses.py
from pydantic import BaseModel, Field
from typing import Generic, TypeVar, Optional, List

T = TypeVar('T')


class ErrorDetail(BaseModel):
    """Error detail for field-level errors"""
    field: str = Field(..., description="Field that caused the error")
    message: str = Field(..., description="Error message")


class SuccessResponse(BaseModel, Generic[T]):
    """Generic success response wrapper"""
    success: bool = Field(default=True, description="Success flag")
    message: str = Field(..., description="Success message")
    data: Optional[T] = Field(None, description="Response data")
    
    class Config:
        json_schema_extra = {
            "example": {
                "success": True,
                "message": "Operation completed successfully",
                "data": {}
            }
        }


class ErrorResponse(BaseModel):
    """Generic error response"""
    success: bool = Field(default=False, description="Success flag")
    message: str = Field(..., description="Error message")
    errorCode: str = Field(..., alias="error_code", description="Error code")
    errors: List[ErrorDetail] = Field(
        default_factory=list,
        description="Field-level errors"
    )
    
    class Config:
        populate_by_name = True
        json_schema_extra = {
            "example": {
                "success": False,
                "message": "Validation failed",
                "error_code": "VALIDATION_ERROR",
                "errors": [
                    {
                        "field": "email",
                        "message": "Email already exists"
                    }
                ]
            }
        }