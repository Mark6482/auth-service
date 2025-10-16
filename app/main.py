import os
import uuid
import logging
from datetime import datetime
from fastapi import FastAPI, Depends, HTTPException, status, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession
import httpx
import asyncio
from typing import Optional

from app.database import get_db, init_db
from app.schemas import UserRegister, UserResponse, UserLogin, Token, TokenVerify, TokenVerifyResponse, TokenData
from app.crud import UserCRUD, TokenCRUD
from app.auth import create_access_token, create_refresh_token, verify_token
from app.dependencies import get_current_active_user, require_role
from app.kafka.producer import event_producer

# Настройка логирования
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(
    title="API Gateway",
    description="Единая точка входа для всех микросервисов доставки еды",
    version="1.0.0"
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Service URLs
USER_SERVICE_URL = os.getenv("USER_SERVICE_URL", "http://localhost:8000")
RESTAURANT_SERVICE_URL = os.getenv("RESTAURANT_SERVICE_URL", "http://localhost:8001")
CART_SERVICE_URL = os.getenv("CART_SERVICE_URL", "http://localhost:8002")
DELIVERY_SERVICE_URL = os.getenv("DELIVERY_SERVICE_URL", "http://localhost:8003")
ORDER_SERVICE_URL = os.getenv("ORDER_SERVICE_URL", "http://localhost:8004")
REVIEW_SERVICE_URL = os.getenv("REVIEW_SERVICE_URL", "http://localhost:8005")

# HTTP Client для проксирования запросов
http_client = httpx.AsyncClient(timeout=30.0)

@app.on_event("startup")
async def startup_event():
    await init_db()
    await event_producer.start()
    logger.info("API Gateway started successfully")

@app.on_event("shutdown")
async def shutdown_event():
    await event_producer.stop()
    await http_client.aclose()
    logger.info("API Gateway stopped")

# Функция для проксирования запросов
async def proxy_request(
    request: Request,
    target_url: str,
    path: str = "",
    require_auth: bool = True,
    allowed_roles: Optional[list] = None
) -> Response:
    """Проксирование запросов к микросервисам"""
    
    # Проверка аутентификации
    if require_auth:
        try:
            # Извлекаем токен из заголовка Authorization
            auth_header = request.headers.get("Authorization")
            if not auth_header or not auth_header.startswith("Bearer "):
                return JSONResponse(
                    status_code=401,
                    content={"detail": "Missing or invalid authorization header"}
                )
            
            token = auth_header.split(" ")[1]
            payload = verify_token(token)
            if not payload or payload.get("type") != "access":
                return JSONResponse(
                    status_code=401,
                    content={"detail": "Invalid token"}
                )
            
            # Проверка роли, если требуется
            if allowed_roles and payload.get("role") not in allowed_roles:
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Insufficient permissions"}
                )
            
            # Добавляем информацию о пользователе в заголовки
            headers = dict(request.headers)
            headers["X-User-Id"] = str(payload.get("user_id"))
            headers["X-User-Email"] = payload.get("email")
            headers["X-User-Role"] = payload.get("role")
            
        except Exception as e:
            logger.error(f"Authentication error: {e}")
            return JSONResponse(
                status_code=401,
                content={"detail": "Authentication failed"}
            )
    else:
        headers = dict(request.headers)
    
    # Удаляем заголовок Authorization для безопасности
    headers.pop("authorization", None)
    headers.pop("Authorization", None)
    
    # Формируем URL
    full_url = f"{target_url}{path}"
    if request.query_params:
        full_url += f"?{request.query_params}"
    
    try:
        # Получаем тело запроса
        body = await request.body()
        
        # Выполняем запрос к микросервису
        response = await http_client.request(
            method=request.method,
            url=full_url,
            headers=headers,
            content=body
        )
        
        # Возвращаем ответ
        return Response(
            content=response.content,
            status_code=response.status_code,
            headers=dict(response.headers)
        )
        
    except httpx.RequestError as e:
        logger.error(f"Request to {full_url} failed: {e}")
        return JSONResponse(
            status_code=503,
            content={"detail": f"Service unavailable: {str(e)}"}
        )
    except Exception as e:
        logger.error(f"Unexpected error during proxy: {e}")
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal server error"}
        )

# Auth Endpoints
@app.post("/auth/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def register(
    user: UserRegister,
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
        refresh_token=refresh_token,
        token_type="bearer"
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
        refresh_token=new_refresh_token,
        token_type="bearer"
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

# Protected endpoint example
@app.get("/protected")
async def protected_route(current_user: TokenData = Depends(get_current_active_user)):
    """Пример защищенного эндпоинта"""
    return {
        "message": f"Hello {current_user.email}!",
        "user_id": current_user.user_id,
        "role": current_user.role
    }

# ============================================================================
# API GATEWAY ROUTES - Проксирование запросов к микросервисам
# ============================================================================

# User Service Routes
@app.api_route("/users/{path:path}", methods=["GET", "POST", "PUT", "DELETE"])
async def user_service_proxy(request: Request, path: str):
    """Проксирование запросов к User Service"""
    return await proxy_request(request, USER_SERVICE_URL, f"/users/{path}")

@app.api_route("/users/profile/{path:path}", methods=["GET", "PUT"])
async def user_profile_proxy(request: Request, path: str):
    """Проксирование запросов к профилю пользователя"""
    return await proxy_request(request, USER_SERVICE_URL, f"/users/profile/{path}")

@app.api_route("/users/couriers/{path:path}", methods=["GET"])
async def courier_info_proxy(request: Request, path: str):
    """Проксирование запросов к информации о курьерах"""
    return await proxy_request(request, USER_SERVICE_URL, f"/users/couriers/{path}")

# Restaurant Service Routes
@app.api_route("/restaurants/{path:path}", methods=["GET", "POST", "PUT", "DELETE"])
async def restaurant_service_proxy(request: Request, path: str):
    """Проксирование запросов к Restaurant Service"""
    # Для публичных эндпоинтов (GET) не требуем аутентификации
    require_auth = request.method != "GET"
    return await proxy_request(request, RESTAURANT_SERVICE_URL, f"/restaurants/{path}", require_auth=require_auth)

# Cart Service Routes
@app.api_route("/cart/{path:path}", methods=["GET", "POST", "PUT", "DELETE"])
async def cart_service_proxy(request: Request, path: str):
    """Проксирование запросов к Cart Service"""
    return await proxy_request(request, CART_SERVICE_URL, f"/cart/{path}")

# Order Service Routes
@app.api_route("/orders/{path:path}", methods=["GET", "POST", "PUT", "DELETE"])
async def order_service_proxy(request: Request, path: str):
    """Проксирование запросов к Order Service"""
    return await proxy_request(request, ORDER_SERVICE_URL, f"/orders/{path}")

# Delivery Service Routes
@app.api_route("/deliveries/{path:path}", methods=["GET", "POST", "PUT", "DELETE"])
async def delivery_service_proxy(request: Request, path: str):
    """Проксирование запросов к Delivery Service"""
    # Для курьеров требуем роль courier
    if "couriers" in path and request.method in ["PUT", "POST"]:
        return await proxy_request(request, DELIVERY_SERVICE_URL, f"/deliveries/{path}", allowed_roles=["courier", "admin"])
    return await proxy_request(request, DELIVERY_SERVICE_URL, f"/deliveries/{path}")

@app.api_route("/couriers/{path:path}", methods=["GET", "PUT", "POST"])
async def courier_service_proxy(request: Request, path: str):
    """Проксирование запросов к Courier Service"""
    # Для обновления статуса курьера требуем роль courier
    if "status" in path and request.method == "PUT":
        return await proxy_request(request, DELIVERY_SERVICE_URL, f"/couriers/{path}", allowed_roles=["courier", "admin"])
    return await proxy_request(request, DELIVERY_SERVICE_URL, f"/couriers/{path}")

# Review Service Routes
@app.api_route("/reviews/{path:path}", methods=["GET", "POST", "PUT", "DELETE"])
async def review_service_proxy(request: Request, path: str):
    """Проксирование запросов к Review Service"""
    # Для публичных эндпоинтов (GET) не требуем аутентификации
    require_auth = request.method != "GET"
    return await proxy_request(request, REVIEW_SERVICE_URL, f"/reviews/{path}", require_auth=require_auth)

# Health check endpoint
@app.get("/health")
async def health_check():
    """Проверка здоровья API Gateway"""
    return {"status": "healthy", "service": "api-gateway"}

# Service status endpoint
@app.get("/services/status")
async def services_status():
    """Проверка статуса всех микросервисов"""
    services = {
        "user-service": USER_SERVICE_URL,
        "restaurant-service": RESTAURANT_SERVICE_URL,
        "cart-service": CART_SERVICE_URL,
        "delivery-service": DELIVERY_SERVICE_URL,
        "order-service": ORDER_SERVICE_URL,
        "review-service": REVIEW_SERVICE_URL,
    }
    
    status = {}
    for service_name, service_url in services.items():
        try:
            response = await http_client.get(f"{service_url}/health", timeout=5.0)
            status[service_name] = {
                "url": service_url,
                "status": "healthy" if response.status_code == 200 else "unhealthy",
                "status_code": response.status_code
            }
        except Exception as e:
            status[service_name] = {
                "url": service_url,
                "status": "unreachable",
                "error": str(e)
            }
    
    return {"services": status}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8006)