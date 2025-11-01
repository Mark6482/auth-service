from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from datetime import datetime, timedelta
from typing import Optional
from ..db.models.token import RefreshToken

class AuthService:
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