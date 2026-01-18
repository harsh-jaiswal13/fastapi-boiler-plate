
from core.settings import get_settings
import bcrypt

settings = get_settings()
salt = settings.SALT

async def createPasswordHash(password:str)->str:
    combined = (salt+password).encode()
    return bcrypt.hashpw(combined, bcrypt.gensalt()).decode("utf-8")

async def verifyPasswordHash(
        password:str,
        hashed_password:str
    )->bool:

    combined = (salt+password).encode()
    return bcrypt.checkpw(combined, hashed_password.encode())
