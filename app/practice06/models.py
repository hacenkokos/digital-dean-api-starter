from enum import Enum
from pydantic import BaseModel, ConfigDict

class StrEnum(str, Enum):
    def __str__(self) -> str:
        return str(self.value)

class Role(StrEnum):
    ADMIN = "admin"
    MANAGER = "manager"
    TEACHER = "teacher"
    STUDENT = "student"

class Action(StrEnum):
    USER_LIST = "user:list"
    USER_READ = "user:read"
    USER_CREATE = "user:create"
    USER_STATUS = "user:status"
    USER_BLOCK = "user:block"
    
    COURSE_CREATE = "course:create"
    COURSE_READ = "course:read"
    COURSE_UPDATE = "course:update"
    COURSE_DELETE = "course:delete"
    
    ASSIGN_TEACHER = "course:assign_teacher"
    UNASSIGN_TEACHER = "course:unassign_teacher"
    ENROLL_STUDENT = "course:enroll_student"
    WITHDRAW_STUDENT = "course:withdraw_student"
    
    GRADE_READ = "grade:read"
    GRADE_WRITE = "grade:write"
    GRADE_UPDATE = "grade:update"

class Principal(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    id: int
    login: str
    role: str
    status_id: int

class Course(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    id: int
    name: str

class Grade(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    student_id: int
    teacher_id: int
    course_id: int
    grade: int

class TokenResponse(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    access_token: str
    token_type: str = "bearer"
    expires_in: int = 900
