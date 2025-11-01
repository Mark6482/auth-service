import logging
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from ....db.session import get_db
from ....schemas.auth import UserLogin, Token, TokenVerify, TokenVerifyResponse
from ....schemas.user import UserRegister, UserResponse
from ....services.user import UserService
from ....services.auth import AuthService
from ....core.security import create_access_token, create_refresh_token, verify_token
from ....api.deps import get_current_active_user
from ....utils.kafka.producer import event_producer

logger = logging.getLogger(__name__)
router = APIRouter()

@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def register(
    user: UserRegister,
    db: AsyncSession = Depends(get_db)
):
    """Регистрация нового пользователя"""
    user_service = UserService(db)
    
    if await user_service.get_user_by_email(user.email):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email already registered"
        )
    
    if await user_service.get_user_by_phone(user.phone):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Phone number already registered"
        )
    
    db_user = await user_service.create_user(user)
    
    # Send user created event to Kafka
    user_event_data = {
        "user_id": db_user.id,
        "email": db_user.email,
        "phone": db_user.phone,
        "first_name": db_user.first_name,
        "last_name": db_user.last_name,
        "role": db_user.role.value,
        "is_active": db_user.is_active,
        "is_verified": db_user.is_verified,
        "created_at": db_user.created_at.isoformat()
    }
    
    await event_producer.send_user_event("user.created", user_event_data)
    
    return db_user

@router.post("/login", response_model=Token)
async def login(
    user_login: UserLogin,
    db: AsyncSession = Depends(get_db)
):
    """Вход в систему"""
    user_service = UserService(db)
    auth_service = AuthService(db)
    
    user = await user_service.authenticate_user(user_login.email, user_login.password)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password"
        )
    
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Inactive user"
        )
    
    token_data = {"user_id": user.id, "email": user.email, "role": user.role.value}
    access_token = create_access_token(token_data)
    refresh_token = create_refresh_token(token_data)
    
    await auth_service.create_refresh_token(user.id, refresh_token)
    
    return Token(
        access_token=access_token,
        refresh_token=refresh_token,
        token_type="bearer"
    )

@router.post("/verify-token", response_model=TokenVerifyResponse)
async def verify_token_endpoint(
    token_verify: TokenVerify
):
    """Валидация JWT токена"""
    payload = verify_token(token_verify.token)
    if not payload:
        return TokenVerifyResponse(valid=False)
    
    if payload.get("type") != "access":
        return TokenVerifyResponse(valid=False)
    
    return TokenVerifyResponse(
        valid=True,
        user_id=payload.get("user_id"),
        email=payload.get("email"),
        role=payload.get("role")
    )

@router.post("/refresh", response_model=Token)
async def refresh_token(
    refresh_token: str,
    db: AsyncSession = Depends(get_db)
):
    """Обновление access token"""
    auth_service = AuthService(db)
    user_service = UserService(db)
    
    db_token = await auth_service.get_refresh_token(refresh_token)
    if not db_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token"
        )
    
    payload = verify_token(refresh_token)
    if not payload or payload.get("type") != "refresh":
        await auth_service.revoke_token(refresh_token)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token"
        )
    
    user = await user_service.get_user_by_id(payload.get("user_id"))
    if not user or not user.is_active:
        await auth_service.revoke_token(refresh_token)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive"
        )
    
    token_data = {"user_id": user.id, "email": user.email, "role": user.role.value}
    new_access_token = create_access_token(token_data)
    new_refresh_token = create_refresh_token(token_data)
    
    await auth_service.revoke_token(refresh_token)
    await auth_service.create_refresh_token(user.id, new_refresh_token)
    
    return Token(
        access_token=new_access_token,
        refresh_token=new_refresh_token,
        token_type="bearer"
    )

@router.post("/logout")
async def logout(
    refresh_token: str,
    current_user = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db)
):
    """Выход из системы"""
    auth_service = AuthService(db)
    await auth_service.revoke_token(refresh_token)
    return {"message": "Successfully logged out"}

@router.get("/protected")
async def protected_route(current_user = Depends(get_current_active_user)):
    """Пример защищенного эндпоинта"""
    return {
        "message": f"Hello {current_user.email}!",
        "user_id": current_user.user_id,
        "role": current_user.role
    }