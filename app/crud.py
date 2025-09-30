from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from app.models import User, RefreshToken
from app.schemas import UserRegister
from app.auth import get_password_hash, verify_password
from datetime import datetime, timedelta
from typing import Optional

class UserCRUD:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def get_user_by_email(self, email: str) -> Optional[User]:
        result = await self.db.execute(select(User).filter(User.email == email))
        return result.scalar_one_or_none()

    async def get_user_by_phone(self, phone: str) -> Optional[User]:
        result = await self.db.execute(select(User).filter(User.phone == phone))
        return result.scalar_one_or_none()

    async def get_user_by_id(self, user_id: int) -> Optional[User]:
        result = await self.db.execute(select(User).filter(User.id == user_id))
        return result.scalar_one_or_none()

    async def create_user(self, user: UserRegister) -> User:
        hashed_password = get_password_hash(user.password)
        db_user = User(
            email=user.email,
            phone=user.phone,
            first_name=user.first_name,
            last_name=user.last_name,
            hashed_password=hashed_password,
            role=user.role
        )
        self.db.add(db_user)
        await self.db.commit()
        await self.db.refresh(db_user)
        return db_user

    async def authenticate_user(self, email: str, password: str) -> Optional[User]:
        user = await self.get_user_by_email(email)
        if not user:
            return None
        if not verify_password(password, user.hashed_password):
            return None
        return user

class TokenCRUD:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def create_refresh_token(self, user_id: int, token: str):
        expires_at = datetime.utcnow() + timedelta(days=7)
        db_token = RefreshToken(
            user_id=user_id,
            token=token,
            expires_at=expires_at
        )
        self.db.add(db_token)
        await self.db.commit()
        await self.db.refresh(db_token)
        return db_token

    async def get_refresh_token(self, token: str) -> Optional[RefreshToken]:
        result = await self.db.execute(
            select(RefreshToken).filter(
                RefreshToken.token == token,
                RefreshToken.is_revoked == False,
                RefreshToken.expires_at > datetime.utcnow()
            )
        )
        return result.scalar_one_or_none()

    async def revoke_token(self, token: str):
        db_token = await self.get_refresh_token(token)
        if db_token:
            db_token.is_revoked = True
            await self.db.commit()

    async def revoke_all_user_tokens(self, user_id: int):
        result = await self.db.execute(
            select(RefreshToken).filter(
                RefreshToken.user_id == user_id,
                RefreshToken.is_revoked == False
            )
        )
        tokens = result.scalars().all()
        for token in tokens:
            token.is_revoked = True
        await self.db.commit()