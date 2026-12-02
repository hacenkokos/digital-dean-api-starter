from fastapi import APIRouter, Depends, HTTPException, status, Path as FastPath
from pathlib import Path

from app.schemas.user_account import UserCreate, UserPublic, LoginRequest
from app.repositories.user_repository import (
    UserRepository, UserAlreadyExists, UserNotFound, UserReferenced
)
from app.api.account_validation import SensitiveRoute

router = APIRouter(prefix="/api/v1", route_class=SensitiveRoute)

DB_FILE = Path("var/digital-dean.sqlite3")

def get_user_repository() -> UserRepository:
    return UserRepository(DB_FILE)

@router.post("/users", response_model=UserPublic, status_code=status.HTTP_201_CREATED)
def register_user(user: UserCreate, repo: UserRepository = Depends(get_user_repository)):
    try:
        return repo.register_user(user)
    except UserAlreadyExists:
        raise HTTPException(status_code=409, detail="user already exists")
    except Exception:
        raise HTTPException(status_code=500, detail="database unavailable")

@router.delete("/users/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_user(
    user_id: int = FastPath(..., gt=0, lt=9223372036854775808),
    repo: UserRepository = Depends(get_user_repository)
):
    try:
        repo.delete_user(user_id)
    except UserNotFound:
        raise HTTPException(status_code=404, detail="user not found")
    except UserReferenced:
        raise HTTPException(status_code=409, detail="user has grade references")
    except Exception:
        raise HTTPException(status_code=500, detail="database unavailable")

@router.patch("/users/{user_id}/block", response_model=UserPublic)
def block_user(
    user_id: int = FastPath(..., gt=0, lt=9223372036854775808),
    repo: UserRepository = Depends(get_user_repository)
):
    try:
        return repo.block_user(user_id)
    except UserNotFound:
        raise HTTPException(status_code=404, detail="user not found")
    except Exception:
        raise HTTPException(status_code=500, detail="database unavailable")

@router.post("/auth/login")
def login(credentials: LoginRequest, repo: UserRepository = Depends(get_user_repository)):
    try:
        raw_password = credentials.password.get_secret_value() if hasattr(credentials.password, "get_secret_value") else credentials.password
        return repo.login(credentials.login, raw_password)
    except Exception:
        raise HTTPException(status_code=500, detail="database unavailable")
