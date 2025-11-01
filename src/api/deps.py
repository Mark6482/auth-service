from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession
from ..db.session import get_db
from ..core.security import verify_token
from ..services.user import UserService
from ..schemas.auth import TokenData

security = HTTPBearer()

async def get_current_user(
    credentials: str = Depends(security),
    db: AsyncSession = Depends(get_db)
) -> TokenData:
    token = credentials.credentials
    payload = verify_token(token)
    if not payload or payload.get("type") != "access":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token"
        )
    
    user_service = UserService(db)
    user = await user_service.get_user_by_id(payload.get("user_id"))
    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive"
        )
    
    return TokenData(
        user_id=user.id,
        email=user.email,
        role=user.role.value
    )

async def get_current_active_user(current_user: TokenData = Depends(get_current_user)):
    return current_user

def require_role(allowed_roles: list):
    def role_checker(current_user: TokenData = Depends(get_current_active_user)):
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions"
            )
        return current_user
    return role_checker