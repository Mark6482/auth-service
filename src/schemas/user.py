from pydantic import BaseModel, EmailStr
from datetime import datetime
from .auth import UserRole

class UserRegister(BaseModel):
    email: EmailStr
    phone: str
    first_name: str
    last_name: str
    password: str
    role: UserRole

class UserResponse(BaseModel):
    id: int
    email: EmailStr
    phone: str
    first_name: str
    last_name: str
    role: UserRole
    is_active: bool
    is_verified: bool
    created_at: datetime

    class Config:
        from_attributes = True