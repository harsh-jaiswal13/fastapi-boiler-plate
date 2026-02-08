from pydantic_settings import BaseSettings
import os
from typing import Optional
current_dir = os.getcwd()

DOTENV = '/home/harsh/Desktop/python/.env'

class Settings(BaseSettings):

    # Application Configuration
    APP_NAME: str = "TODO"
    DATABASE_URI: Optional[str] = None 

    # Database Configuration
    POSTGRES_SERVER: str
    POSTGRES_USER: str
    POSTGRES_PASSWORD: str
    POSTGRES_DB: str
    POSTGRES_PORT: str

    JWT_SECRET_KEY: str = "your-super-secret-key-change-in-production"
    JWT_REFRESH_SECRET_KEY: str = "your-refresh-secret-key-change-in-production"
    JWT_ALGORITHM: str = "HS256"

    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    SALT: str


    REDIS_URL: str = "redis://localhost:6379"
    REDIS_PASSWORD: Optional[str] = None
    REDIS_DB: int = 0
    REDIS_MAX_CONNECTIONS: int = 10
    
    # Blacklist settings
    BLACKLIST_PREFIX: str = "blacklist:"
    SESSION_PREFIX: str = "session:"
    USER_SESSIONS_PREFIX: str = "user_sessions:"
    class Config:
        env_file = DOTENV
        env_file_encoding = "utf-8"
        case_sensitive = True
        extra = "allow"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.DATABASE_URI = (
            f"postgresql+asyncpg://{self.POSTGRES_USER}:{self.POSTGRES_PASSWORD}"
            f"@{self.POSTGRES_SERVER}:{self.POSTGRES_PORT}/{self.POSTGRES_DB}"
        )


def get_settings() -> Settings:
    return Settings()
