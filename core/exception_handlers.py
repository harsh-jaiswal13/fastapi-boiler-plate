# core/exception_handlers.py
from fastapi import Request, status
from fastapi.responses import JSONResponse
from fastapi import FastAPI
from core.exceptions import AppException
from core.responses import ErrorResponse, ErrorDetail
from fastapi.exceptions import RequestValidationError
from sqlalchemy.exc import SQLAlchemyError
from core.settings import get_settings
import logging

settings = get_settings()
logger = logging.getLogger(__name__)


async def handle_app_exception(request: Request, exc: AppException) -> JSONResponse:
    """
    Handle custom AppException
    
    These are business logic exceptions raised by service layer
    """
    logger.warning(
        f"AppException: {exc.message} | Code: {exc.error_code} | "
        f"Path: {request.url.path} | Method: {request.method}"
    )
    
    return JSONResponse(
        status_code=exc.status_code,
        content=ErrorResponse(
            message=exc.message,
            errorCode=exc.error_code,
            errors=exc.errors or []
        ).model_dump(),
    )


async def handle_validation_exception(
    request: Request,
    exc: RequestValidationError,
) -> JSONResponse:
    """
    Handle Pydantic validation errors
    
    These occur when request body/params don't match schema
    """
    logger.warning(
        f"ValidationError: {len(exc.errors())} errors | "
        f"Path: {request.url.path} | Method: {request.method}"
    )
    
    # Format Pydantic errors to match our ErrorDetail structure
    formatted_errors = [
        ErrorDetail(
            field=".".join(str(loc) for loc in err["loc"]),
            message=err["msg"]
        )
        for err in exc.errors()
    ]
    
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content=ErrorResponse(
            message="Invalid request parameters",
            errorCode="VALIDATION_ERROR",
            errors=formatted_errors,
        ).model_dump(),
    )


async def handle_sqlalchemy_exception(
    request: Request,
    exc: SQLAlchemyError
) -> JSONResponse:
    """
    Handle database errors
    
    These are unexpected database errors
    """
    logger.error(
        f"DatabaseError: {str(exc)} | "
        f"Path: {request.url.path} | Method: {request.method}",
        exc_info=True
    )
    
    # Don't expose internal DB errors to clients in production
    error_message = (
        "Database error occurred"
        if settings.ENVIRONMENT == "production"
        else str(exc)
    )
    
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content=ErrorResponse(
            message="Database operation failed",
            errorCode="DATABASE_ERROR",
            errors=[
                ErrorDetail(
                    field="database",
                    message=error_message
                )
            ]
        ).model_dump(),
    )


async def handle_generic_exception(
    request: Request,
    exc: Exception
) -> JSONResponse:
    """
    Catch-all handler for unexpected exceptions
    
    Last line of defense
    """
    logger.error(
        f"UnhandledException: {type(exc).__name__}: {str(exc)} | "
        f"Path: {request.url.path} | Method: {request.method}",
        exc_info=True
    )
    
    # Don't expose internal errors to clients in production
    error_message = (
        "An unexpected error occurred"
        if settings.ENVIRONMENT == "production"
        else str(exc)
    )
    
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content=ErrorResponse(
            message="Internal server error",
            errorCode="INTERNAL_SERVER_ERROR",
            errors=[
                ErrorDetail(
                    field="server",
                    message=error_message
                )
            ]
        ).model_dump(),
    )


def register_exception_handlers(app: FastAPI) -> None:
    """
    Register all global exception handlers
    
    Order matters: More specific exceptions should come first
    """
    # Custom application exceptions
    app.add_exception_handler(AppException, handle_app_exception)
    
    # Pydantic validation errors
    app.add_exception_handler(RequestValidationError, handle_validation_exception)
    
    # Database errors
    app.add_exception_handler(SQLAlchemyError, handle_sqlalchemy_exception)
    
    # Catch-all for unexpected exceptions
    app.add_exception_handler(Exception, handle_generic_exception)
    
    logger.info("Exception handlers registered successfully")