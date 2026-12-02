from fastapi import APIRouter, Depends, HTTPException, status, Query, Path as FastPath
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pathlib import Path
from typing import List, Optional

from app.schemas.user_account import UserCreate, UserPublic, LoginRequest
from app.api.account_validation import SensitiveRoute
from .config import get_security_settings, SecuritySettings
from .tokens import read_access_token, issue_access_token, BadToken
from .models import Principal, Course, Grade, TokenResponse, Role
from .service import DeanService
from .policy import role_allows, Action

router = APIRouter(prefix="/api/v1", route_class=SensitiveRoute)
security_scheme = HTTPBearer(auto_error=False)

DB_FILE = Path("var/digital-dean.sqlite3")

def get_service() -> DeanService:
    return DeanService(DB_FILE)

def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_scheme),
    settings: SecuritySettings = Depends(get_security_settings),
    service: DeanService = Depends(get_service)
) -> Principal:
    if not credentials or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="authentication required", headers={"WWW-Authenticate": "Bearer"})
    try:
        user_id = read_access_token(credentials.credentials, settings)
    except BadToken:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="authentication required", headers={"WWW-Authenticate": "Bearer"})
        
    user = service.get_authenticated_user(user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="authentication required", headers={"WWW-Authenticate": "Bearer"})
        
    if user.role == "none":
        raise HTTPException(status_code=403, detail="operation forbidden")
        
    if user.status_id != 1 and user.role != Role.ADMIN:
        raise HTTPException(status_code=401, detail="authentication required", headers={"WWW-Authenticate": "Bearer"})
        
    return user

@router.post("/auth/login", response_model=TokenResponse)
def login(credentials: LoginRequest, service: DeanService = Depends(get_service), settings: SecuritySettings = Depends(get_security_settings)):
    raw_password = credentials.password.get_secret_value() if hasattr(credentials.password, "get_secret_value") else credentials.password
    user = service.login(credentials.login, raw_password)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="authentication required", headers={"WWW-Authenticate": "Bearer"})
    token = issue_access_token(user.id, settings)
    return TokenResponse(access_token=token)

@router.get("/auth/me")
def get_me(current_user: Principal = Depends(get_current_user)):
    return {
        "id": current_user.id,
        "login": current_user.login,
        "role": current_user.role,
        "status_id": current_user.status_id
    }

@router.get("/users", response_model=List[UserPublic])
def read_users(
    limit: int = Query(100, ge=1, le=100),
    offset: int = Query(0, ge=0),
    current_user: Principal = Depends(get_current_user),
    service: DeanService = Depends(get_service)
):
    if not role_allows(current_user.role, Action.USER_LIST):
        raise HTTPException(status_code=403, detail="operation forbidden")
    from app.db.connection import open_database
    with open_database(service.db_path) as con:
        rows = con.execute('SELECT id, name, email, login, status_id FROM "user" ORDER BY id LIMIT ? OFFSET ?', (limit, offset)).fetchall()
        return [UserPublic(id=r["id"], name=r["name"], email=r["email"], login=r["login"], status_id=r["status_id"]) for r in rows]

@router.get("/users/{user_id}", response_model=UserPublic)
def read_user(user_id: int, current_user: Principal = Depends(get_current_user), service: DeanService = Depends(get_service)):
    if not role_allows(current_user.role, Action.USER_READ):
        raise HTTPException(status_code=403, detail="operation forbidden")
    from app.db.connection import open_database
    with open_database(service.db_path) as con:
        row = con.execute('SELECT id, name, email, login, status_id FROM "user" WHERE id=?', (user_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="resource not found")
        return UserPublic(id=row["id"], name=row["name"], email=row["email"], login=row["login"], status_id=row["status_id"])

@router.post("/users", response_model=UserPublic, status_code=status.HTTP_201_CREATED)
def create_user_by_admin_route(user: UserCreate, current_user: Principal = Depends(get_current_user), service: DeanService = Depends(get_service)):
    try:
        return service.create_user_by_admin(current_user, user)
    except PermissionError:
        raise HTTPException(status_code=403, detail="operation forbidden")
    except Exception:
        raise HTTPException(status_code=409, detail="operation conflicts with current state")

@router.patch("/users/{user_id}/status", response_model=UserPublic)
def change_user_status_route(user_id: int, payload: dict, current_user: Principal = Depends(get_current_user), service: DeanService = Depends(get_service)):
    if "status_id" not in payload or isinstance(payload["status_id"], bool) or payload["status_id"] not in (0, 1, 2):
        raise HTTPException(status_code=422)
    try:
        res = service.change_user_status(current_user, user_id, payload["status_id"])
        if not res:
            raise HTTPException(status_code=404, detail="resource not found")
        return res
    except PermissionError:
        raise HTTPException(status_code=403, detail="operation forbidden")

@router.patch("/users/{user_id}/block", response_model=UserPublic)
def block_user_route(user_id: int, current_user: Principal = Depends(get_current_user), service: DeanService = Depends(get_service)):
    try:
        res = service.change_user_status(current_user, user_id, 2)
        if not res:
            raise HTTPException(status_code=404, detail="resource not found")
        return res
    except PermissionError:
        raise HTTPException(status_code=403, detail="operation forbidden")

@router.get("/courses", response_model=List[Course])
def read_courses(current_user: Principal = Depends(get_current_user), service: DeanService = Depends(get_service)):
    try:
        return service.get_courses(current_user)
    except PermissionError:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="operation forbidden")

@router.get("/courses/{course_id}", response_model=Course)
def read_course(course_id: int, current_user: Principal = Depends(get_current_user), service: DeanService = Depends(get_service)):
    try:
        course = service.get_course_by_id(current_user, course_id)
        if not course:
            raise HTTPException(status_code=404, detail="resource not found")
        return course
    except PermissionError:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="operation forbidden")

@router.post("/courses", response_model=Course, status_code=status.HTTP_201_CREATED)
def create_course(payload: dict, current_user: Principal = Depends(get_current_user), service: DeanService = Depends(get_service)):
    if "name" not in payload or not isinstance(payload["name"], str) or not payload["name"].strip():
        raise HTTPException(status_code=422, detail="Invalid name")
    try:
        return service.create_course(current_user, payload["name"])
    except PermissionError:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="operation forbidden")

@router.patch("/courses/{course_id}", response_model=Course)
def update_course(course_id: int, payload: dict, current_user: Principal = Depends(get_current_user), service: DeanService = Depends(get_service)):
    if "name" not in payload or not isinstance(payload["name"], str) or not payload["name"].strip():
        raise HTTPException(status_code=422, detail="Invalid name")
    try:
        course = service.update_course(current_user, course_id, payload["name"])
        if not course:
            raise HTTPException(status_code=404, detail="resource not found")
        return course
    except PermissionError:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="operation forbidden")

@router.delete("/courses/{course_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_course(course_id: int, current_user: Principal = Depends(get_current_user), service: DeanService = Depends(get_service)):
    try:
        success = service.delete_course(current_user, course_id)
        if not success:
            raise HTTPException(status_code=404, detail="resource not found")
    except PermissionError:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="operation forbidden")
    except ValueError:
        raise HTTPException(status_code=409, detail="operation conflicts with current state")

@router.put("/courses/{course_id}/teachers/{user_id}")
def assign_teacher(course_id: int, user_id: int, current_user: Principal = Depends(get_current_user), service: DeanService = Depends(get_service)):
    try:
        service.assign_teacher(current_user, course_id, user_id)
    except PermissionError:
        raise HTTPException(status_code=403, detail="operation forbidden")
    except ValueError:
        raise HTTPException(status_code=409, detail="operation conflicts with current state")

@router.delete("/courses/{course_id}/teachers/{user_id}", status_code=204)
def unassign_teacher(course_id: int, user_id: int, current_user: Principal = Depends(get_current_user), service: DeanService = Depends(get_service)):
    try:
        service.unassign_teacher(current_user, course_id, user_id)
    except PermissionError:
        raise HTTPException(status_code=403, detail="operation forbidden")

@router.put("/courses/{course_id}/students/{user_id}")
def enroll_student(course_id: int, user_id: int, current_user: Principal = Depends(get_current_user), service: DeanService = Depends(get_service)):
    try:
        service.enroll_student(current_user, course_id, user_id)
    except PermissionError:
        raise HTTPException(status_code=403, detail="operation forbidden")
    except KeyError:
        raise HTTPException(status_code=404, detail="resource not found")
    except ValueError:
        raise HTTPException(status_code=409, detail="operation conflicts with current state")

@router.delete("/courses/{course_id}/students/{user_id}", status_code=204)
def withdraw_student(course_id: int, user_id: int, current_user: Principal = Depends(get_current_user), service: DeanService = Depends(get_service)):
    try:
        service.withdraw_student(current_user, course_id, user_id)
    except PermissionError:
        raise HTTPException(status_code=403, detail="operation forbidden")

@router.get("/courses/{course_id}/grades", response_model=List[Grade])
def read_grades(course_id: int, current_user: Principal = Depends(get_current_user), service: DeanService = Depends(get_service)):
    if current_user.role not in (Role.MANAGER, Role.TEACHER):
        raise HTTPException(status_code=403, detail="operation forbidden")
    try:
        return service.get_grades(current_user, course_id)
    except PermissionError:
        raise HTTPException(status_code=403, detail="operation forbidden")
    except KeyError:
        raise HTTPException(status_code=404, detail="resource not found")

@router.post("/courses/{course_id}/grades", response_model=Grade, status_code=201)
def create_grade(course_id: int, payload: dict, current_user: Principal = Depends(get_current_user), service: DeanService = Depends(get_service)):
    if any(k in payload for f in payload for k in ("teacher_id", "role_id", "is_admin")):
        raise HTTPException(status_code=422)
    if "student_id" not in payload or "grade" not in payload:
        raise HTTPException(status_code=422)
    s_id, val = payload["student_id"], payload["grade"]
    if isinstance(val, bool) or not isinstance(val, int) or not (0 <= val <= 100):
        raise HTTPException(status_code=422)
    try:
        return service.create_grade(current_user, course_id, s_id, val)
    except PermissionError:
        raise HTTPException(status_code=403, detail="operation forbidden")
    except KeyError:
        raise HTTPException(status_code=404, detail="resource not found")
    except ValueError:
        raise HTTPException(status_code=409, detail="operation conflicts with current state")

@router.patch("/courses/{course_id}/grades/{student_id}", response_model=Grade)
def update_grade(course_id: int, student_id: int, payload: dict, current_user: Principal = Depends(get_current_user), service: DeanService = Depends(get_service)):
    if "grade" not in payload:
        raise HTTPException(status_code=422)
    val = payload["grade"]
    if isinstance(val, bool) or not isinstance(val, int) or not (0 <= val <= 100):
        raise HTTPException(status_code=422)
    try:
        return service.update_grade(current_user, course_id, student_id, val)
    except PermissionError:
        raise HTTPException(status_code=403, detail="operation forbidden")
    except KeyError:
        raise HTTPException(status_code=404, detail="resource not found")

@router.get("/me/grades", response_model=List[Grade])
def read_personal_grades(current_user: Principal = Depends(get_current_user), service: DeanService = Depends(get_service)):
    try:
        return service.get_personal_grades(current_user)
    except PermissionError:
        raise HTTPException(status_code=403, detail="operation forbidden")
