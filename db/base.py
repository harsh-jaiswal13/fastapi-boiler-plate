from db.base_class import Base

# Import ALL models here
from models.user_model import User, Task
from models.auth_model import *
__all__ = ["Base"]