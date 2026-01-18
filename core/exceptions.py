# core/exceptions.py
from typing import Optional, List, Any


class AppException(Exception):
    """
    Custom application exception
    
    Raised by service layer for business logic errors
    """
    
    def __init__(
        self,
        message: str,
        error_code: str,
        status_code: int,
        errors: Optional[List[dict]] = None
    ):
        self.message = message
        self.error_code = error_code
        self.status_code = status_code
        self.errors = errors or []
        super().__init__(self.message)
    
    def __str__(self):
        return f"{self.error_code}: {self.message}"
    
    def __repr__(self):
        return (
            f"AppException(message={self.message!r}, "
            f"error_code={self.error_code!r}, "
            f"status_code={self.status_code})"
        )