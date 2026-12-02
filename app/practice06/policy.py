from .models import Role, Action

ROLE_ACTIONS = {
    Role.ADMIN: {
        Action.USER_LIST, Action.USER_READ, Action.USER_CREATE, 
        Action.USER_STATUS, Action.USER_BLOCK
    },
    Role.MANAGER: {
        Action.COURSE_CREATE, Action.COURSE_READ, Action.COURSE_UPDATE, Action.COURSE_DELETE,
        Action.ASSIGN_TEACHER, Action.UNASSIGN_TEACHER, 
        Action.ENROLL_STUDENT, Action.WITHDRAW_STUDENT,
        Action.GRADE_READ
    },
    Role.TEACHER: {
        Action.COURSE_READ, Action.ENROLL_STUDENT, 
        Action.GRADE_READ, Action.GRADE_WRITE, Action.GRADE_UPDATE
    },
    Role.STUDENT: {
        Action.COURSE_READ, Action.GRADE_READ
    }
}

def role_allows(role: str, action: str) -> bool:
    if role not in ROLE_ACTIONS:
        return False
    return action in ROLE_ACTIONS[role]
