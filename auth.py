import os
import logging
from datetime import datetime, timedelta, timezone
from typing import Annotated

import jwt
import psycopg
from dotenv import load_dotenv
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pwdlib import PasswordHash
from psycopg.rows import dict_row
from database import get_conn

load_dotenv()

logger = logging.getLogger(__name__)

SECRET_KEY = os.getenv("SECRET_KEY")
ALGORITHM = os.getenv("ALGORITHM")
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES","30"))


if not SECRET_KEY:
    raise RuntimeError("Missing SECRET_KEY in .env")

password_hash = PasswordHash.recommended()
security = HTTPBearer(auto_error=False)

#jwt helper
def create_access_token(data: dict,expires_minutes: int) -> str:
    to_encode = data.copy()
    now = datetime.now(timezone.utc)
    expire = now + timedelta(minutes=expires_minutes)
    to_encode.update({
        "exp": expire,
        "iat": now,
        "type": "access_token"
    })
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

#Get current user dependency
def get_current_user(
        credentials: Annotated[HTTPAuthorizationCredentials, Depends(security)],
        conn: Annotated[psycopg.Connection, Depends(get_conn)],
) -> dict:

    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"}
        )

    token = credentials.credentials

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id: str = payload.get("sub")
        token_type: str = payload.get("type")

        if user_id is None or token_type != "access_token":
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")

        try:
            user_id = int(user_id)
        except ValueError:
            raise HTTPException(status_code=401, detail="Invalid token format")
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid Token")
    try:
        with conn.cursor(row_factory=dict_row) as cur:
            cur.execute("SELECT id, username, email, role FROM users WHERE id = %s", (user_id,))
            user = cur.fetchone()
    except psycopg.Error as e:
        logger.error(f"Database error in get_current_user: {e}")
        raise HTTPException(status_code=500, detail="Authentication service unavailable")
       
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
            
    return user


#Role Based Access Control
def require_role(required_role: str):
    def role_checker(current_user: Annotated[dict, Depends(get_current_user)]):
        
        
        if current_user["role"] != required_role:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Not authorized"
            )

        return current_user
    return role_checker


        
        