from fastapi import FastAPI, Depends, HTTPException, status, BackgroundTasks
from sqlalchemy.ext.asyncio import AsyncSession
import httpx

from app.database import get_db, init_db
from app.schemas import (
    UserRegister, UserResponse, UserLogin, Token, 
    TokenVerify, TokenVerifyResponse, UserCreateEvent, TokenData
)
from app.crud import UserCRUD, TokenCRUD
from app.auth import create_access_token, create_refresh_token, verify_token
from app.dependencies import get_current_active_user

app = FastAPI(
    title="Auth Service API Gateway",
    description="Микросервис для аутентификации, авторизации и маршрутизации запросов",
    version="1.0.0"
)

# Service URLs (в реальном проекте использовать service discovery)
USER_SERVICE_URL = "http://localhost:8001"
ORDER_SERVICE_URL = "http://localhost:8004"
REVIEW_SERVICE_URL = "http://localhost:8005"

@app.on_event("startup")
async def startup_event():
    await init_db()

# Background task to notify other services about new user
async def notify_user_service(user_data: UserCreateEvent):
    async with httpx.AsyncClient() as client:
        try:
            await client.post(
                f"{USER_SERVICE_URL}/users",
                json=user_data.dict(),
                timeout=10.0
            )
        except httpx.RequestError:
            # В реальном проекте добавить retry logic и dead letter queue
            print(f"Failed to notify user service about user {user_data.user_id}")

# Auth Endpoints
@app.post("/auth/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def register(
    user: UserRegister,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db)
):
    """Регистрация нового пользователя"""
    user_crud = UserCRUD(db)
    
    # Check if user already exists
    if await user_crud.get_user_by_email(user.email):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email already registered"
        )
    
    if await user_crud.get_user_by_phone(user.phone):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Phone number already registered"
        )
    
    # Create user
    db_user = await user_crud.create_user(user)
    
    # Notify user service about new user
    user_event = UserCreateEvent(
        user_id=db_user.id,
        email=db_user.email,
        phone=db_user.phone,
        first_name=db_user.first_name,
        last_name=db_user.last_name,
        role=db_user.role
    )
    background_tasks.add_task(notify_user_service, user_event)
    
    return db_user

@app.post("/auth/login", response_model=Token)
async def login(
    user_login: UserLogin,
    db: AsyncSession = Depends(get_db)
):
    """Вход в систему"""
    user_crud = UserCRUD(db)
    token_crud = TokenCRUD(db)
    
    user = await user_crud.authenticate_user(user_login.email, user_login.password)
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
    
    # Create tokens
    token_data = {"user_id": user.id, "email": user.email, "role": user.role.value}
    access_token = create_access_token(token_data)
    refresh_token = create_refresh_token(token_data)
    
    # Store refresh token
    await token_crud.create_refresh_token(user.id, refresh_token)
    
    return Token(
        access_token=access_token,
        refresh_token=refresh_token
    )

@app.post("/auth/verify-token", response_model=TokenVerifyResponse)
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

@app.post("/auth/refresh", response_model=Token)
async def refresh_token(
    refresh_token: str,
    db: AsyncSession = Depends(get_db)
):
    """Обновление access token"""
    token_crud = TokenCRUD(db)
    user_crud = UserCRUD(db)
    
    # Verify refresh token in database
    db_token = await token_crud.get_refresh_token(refresh_token)
    if not db_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token"
        )
    
    # Verify JWT
    payload = verify_token(refresh_token)
    if not payload or payload.get("type") != "refresh":
        await token_crud.revoke_token(refresh_token)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token"
        )
    
    # Get user
    user = await user_crud.get_user_by_id(payload.get("user_id"))
    if not user or not user.is_active:
        await token_crud.revoke_token(refresh_token)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive"
        )
    
    # Create new tokens
    token_data = {"user_id": user.id, "email": user.email, "role": user.role.value}
    new_access_token = create_access_token(token_data)
    new_refresh_token = create_refresh_token(token_data)
    
    # Revoke old token and store new one
    await token_crud.revoke_token(refresh_token)
    await token_crud.create_refresh_token(user.id, new_refresh_token)
    
    return Token(
        access_token=new_access_token,
        refresh_token=new_refresh_token
    )

@app.post("/auth/logout")
async def logout(
    refresh_token: str,
    current_user: TokenData = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db)
):
    """Выход из системы"""
    token_crud = TokenCRUD(db)
    await token_crud.revoke_token(refresh_token)
    return {"message": "Successfully logged out"}

# API Gateway Endpoints
@app.get("/api/users/{user_id}")
async def get_user_profile(
    user_id: int,
    current_user: TokenData = Depends(get_current_active_user),
):
    """Получить профиль пользователя (прокси к user-service)"""
    async with httpx.AsyncClient() as client:
        try:
            response = await client.get(f"{USER_SERVICE_URL}/users/{user_id}")
            return response.json()
        except httpx.RequestError:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="User service unavailable"
            )

@app.get("/api/orders")
async def get_user_orders(
    current_user: TokenData = Depends(get_current_active_user),
):
    """Получить заказы пользователя (прокси к order-service)"""
    async with httpx.AsyncClient() as client:
        try:
            response = await client.get(
                f"{ORDER_SERVICE_URL}/users/{current_user.user_id}/orders",
                headers={"Authorization": f"Bearer {current_user.access_token}"}
            )
            return response.json()
        except httpx.RequestError:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Order service unavailable"
            )

# Protected endpoint example
@app.get("/protected")
async def protected_route(current_user: TokenData = Depends(get_current_active_user)):
    """Пример защищенного эндпоинта"""
    return {
        "message": f"Hello {current_user.email}!",
        "user_id": current_user.user_id,
        "role": current_user.role
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8006)