from pydantic import BaseModel, EmailStr
from datetime import datetime
from typing import Optional
from enum import Enum

class UserRole(str, Enum):
    USER = "client"
    COURIER = "courier"
    ADMIN = "admin"

class UserRegister(BaseModel):
    email: EmailStr
    phone: str
    first_name: str
    last_name: str
    password: str
    role: UserRole  # УБИРАЕМ значение по умолчанию

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class Token(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str

class TokenVerify(BaseModel):
    token: str

class TokenVerifyResponse(BaseModel):
    valid: bool
    user_id: Optional[int] = None
    email: Optional[str] = None
    role: Optional[str] = None

class TokenData(BaseModel):
    user_id: int
    email: str
    role: str

class UserResponse(BaseModel):
    id: int
    email: EmailStr
    phone: str
    first_name: str
    last_name: str
    role: UserRole  # Используем enum
    is_active: bool
    is_verified: bool
    created_at: datetime

    class Config:
        from_attributes = True