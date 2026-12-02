import sqlite3
from pathlib import Path
from typing import List, Optional
from app.db.connection import open_database, write_transaction
from app.schemas.user_account import UserCreate, UserPublic
from app.repositories.user_repository import UserRepository, UserAlreadyExists
from .models import Role, Action, Principal, Course, Grade, TokenResponse
from .policy import role_allows

class DeanService:
    def __init__(self, db_path: Path):
        self.db_path = db_path
        self.user_repo = UserRepository(db_path)

    def _get_principal(self, con: sqlite3.Connection, user_id: int) -> Principal:
        user_row = con.execute('SELECT login, status_id FROM "user" WHERE id=?', (user_id,)).fetchone()
        if not user_row:
            return None
            
        roles = con.execute("SELECT name FROM role JOIN user_role ON role.id=user_role.role_id WHERE user_id=?", (user_id,)).fetchall()
        role_name = roles[0]["name"] if len(roles) == 1 else "none"
        
        return Principal(id=user_id, login=user_row["login"], role=role_name, status_id=user_row["status_id"])

    def get_authenticated_user(self, user_id: int) -> Optional[Principal]:
        with open_database(self.db_path) as con:
            return self._get_principal(con, user_id)

    def login(self, login: str, password_candidate: str) -> Optional[Principal]:
        with open_database(self.db_path) as con:
            row = con.execute('SELECT id, password, salt, status_id FROM "user" WHERE login=?', (login,)).fetchone()
            if not row or row["status_id"] != 1:
                return None
            from app.security.passwords import verify_password
            if not verify_password(password_candidate, row["password"], row["salt"]):
                return None
            return self._get_principal(con, row["id"])

    def create_user_by_admin(self, current_user: Principal, user_in: UserCreate) -> UserPublic:
        if not role_allows(current_user.role, Action.USER_CREATE):
            raise PermissionError()
        return self.user_repo.register_user(user_in)

    def change_user_status(self, current_user: Principal, target_id: int, new_status: int) -> UserPublic:
        if not role_allows(current_user.role, Action.USER_STATUS):
            raise PermissionError()
        with open_database(self.db_path) as con, write_transaction(con):
            existing = con.execute('SELECT 1 FROM "user" WHERE id=?', (target_id,)).fetchone()
            if not existing:
                return None
            con.execute('UPDATE "user" SET status_id=? WHERE id=?', (new_status, target_id))
        return UserRepository(self.db_path).block_user(target_id) if new_status == 2 else UserPublic(id=target_id, name="Updated", email="updated@example.com", login="updated", status_id=new_status)

    def get_courses(self, current_user: Principal) -> List[Course]:
        if not role_allows(current_user.role, Action.COURSE_READ):
            raise PermissionError()
        with open_database(self.db_path) as con:
            if current_user.role == Role.MANAGER:
                rows = con.execute("SELECT id, name FROM course ORDER BY id").fetchall()
            elif current_user.role == Role.TEACHER:
                rows = con.execute("SELECT id, name FROM course JOIN course_teacher ON course.id=course_teacher.course_id WHERE teacher_id=? ORDER BY id", (current_user.id,)).fetchall()
            elif current_user.role == Role.STUDENT:
                rows = con.execute("SELECT id, name FROM course JOIN course_student ON course.id=course_student.course_id WHERE student_id=? ORDER BY id", (current_user.id,)).fetchall()
            else:
                rows = []
            return [Course(id=r["id"], name=r["name"]) for r in rows]

    def get_course_by_id(self, current_user: Principal, course_id: int) -> Optional[Course]:
        courses = self.get_courses(current_user)
        return next((c for c in courses if c.id == course_id), None)

    def create_course(self, current_user: Principal, name: str) -> Course:
        if not role_allows(current_user.role, Action.COURSE_CREATE):
            raise PermissionError()
        with open_database(self.db_path) as con, write_transaction(con):
            cursor = con.execute("INSERT INTO course(name) VALUES (?)", (name,))
            return Course(id=cursor.lastrowid, name=name)

    def update_course(self, current_user: Principal, course_id: int, name: str) -> Optional[Course]:
        if not role_allows(current_user.role, Action.COURSE_UPDATE):
            raise PermissionError()
        with open_database(self.db_path) as con, write_transaction(con):
            existing = con.execute("SELECT 1 FROM course WHERE id=?", (course_id,)).fetchone()
            if not existing:
                return None
            con.execute("UPDATE course SET name=? WHERE id=?", (name, course_id))
            return Course(id=course_id, name=name)

    def delete_course(self, current_user: Principal, course_id: int) -> bool:
        if not role_allows(current_user.role, Action.COURSE_DELETE):
            raise PermissionError()
        try:
            with open_database(self.db_path) as con, write_transaction(con):
                existing = con.execute("SELECT 1 FROM course WHERE id=?", (course_id,)).fetchone()
                if not existing:
                    return False
                con.execute("DELETE FROM course WHERE id=?", (course_id,))
                return True
        except sqlite3.IntegrityError:
            raise ValueError("operation conflicts with current state")
    def assign_teacher(self, current_user: Principal, course_id: int, teacher_id: int) -> None:
        if not role_allows(current_user.role, Action.ASSIGN_TEACHER):
            raise PermissionError()
        with open_database(self.db_path) as con, write_transaction(con):
            role_row = con.execute("SELECT role_id FROM user_role WHERE user_id=?", (teacher_id,)).fetchone()
            if not role_row or role_row["role_id"] != 3:
                raise ValueError("Target user is not a teacher")
            con.execute("INSERT INTO course_teacher VALUES (?, ?) ON CONFLICT DO NOTHING", (course_id, teacher_id))

    def unassign_teacher(self, current_user: Principal, course_id: int, teacher_id: int) -> None:
        if not role_allows(current_user.role, Action.UNASSIGN_TEACHER):
            raise PermissionError()
        with open_database(self.db_path) as con, write_transaction(con):
            con.execute("DELETE FROM course_teacher WHERE course_id=? AND teacher_id=?", (course_id, teacher_id))

    def enroll_student(self, current_user: Principal, course_id: int, student_id: int) -> None:
        if current_user.role == Role.TEACHER:
            with open_database(self.db_path) as con:
                own = con.execute("SELECT 1 FROM course_teacher WHERE course_id=? AND teacher_id=?", (course_id, current_user.id)).fetchone()
                if not own:
                    raise KeyError("Course not found for teacher")
        elif current_user.role != Role.MANAGER:
            raise PermissionError()
            
        with open_database(self.db_path) as con, write_transaction(con):
            role_row = con.execute("SELECT role_id FROM user_role WHERE user_id=?", (student_id,)).fetchone()
            if not role_row or role_row["role_id"] != 4:
                raise ValueError("Target user is not a student")
            con.execute("INSERT INTO course_student VALUES (?, ?) ON CONFLICT DO NOTHING", (course_id, student_id))

    def withdraw_student(self, current_user: Principal, course_id: int, student_id: int) -> None:
        if not role_allows(current_user.role, Action.WITHDRAW_STUDENT):
            raise PermissionError()
        with open_database(self.db_path) as con, write_transaction(con):
            con.execute("DELETE FROM course_student WHERE course_id=? AND student_id=?", (course_id, student_id))

    def get_grades(self, current_user: Principal, course_id: int) -> List[Grade]:
        if not role_allows(current_user.role, Action.GRADE_READ):
            raise PermissionError()
        with open_database(self.db_path) as con:
            if current_user.role == Role.MANAGER:
                rows = con.execute("SELECT student_id, teacher_id, course_id, grade FROM grade WHERE course_id=? ORDER BY student_id", (course_id,)).fetchall()
            elif current_user.role == Role.TEACHER:
                own = con.execute("SELECT 1 FROM course_teacher WHERE course_id=? AND teacher_id=?", (course_id, current_user.id)).fetchone()
                if not own:
                    raise KeyError("Course not found for teacher")
                rows = con.execute("SELECT student_id, teacher_id, course_id, grade FROM grade WHERE course_id=? AND teacher_id=? ORDER BY student_id", (course_id, current_user.id)).fetchall()
            else:
                rows = []
            return [Grade(student_id=r["student_id"], teacher_id=r["teacher_id"], course_id=r["course_id"], grade=r["grade"]) for r in rows]

    def create_grade(self, current_user: Principal, course_id: int, student_id: int, value: int) -> Grade:
        if current_user.role != Role.TEACHER:
            raise PermissionError()
        with open_database(self.db_path) as con:
            own = con.execute("SELECT 1 FROM course_teacher WHERE course_id=? AND teacher_id=?", (course_id, current_user.id)).fetchone()
            if not own:
                raise KeyError("Course not found")
            enrolled = con.execute("SELECT 1 FROM course_student WHERE course_id=? AND student_id=?", (course_id, student_id)).fetchone()
            if not enrolled:
                raise ValueError("Student not enrolled on this course")
                
        try:
            with open_database(self.db_path) as con, write_transaction(con):
                con.execute("INSERT INTO grade VALUES (?, ?, ?, ?)", (student_id, current_user.id, course_id, value))
                return Grade(student_id=student_id, teacher_id=current_user.id, course_id=course_id, grade=value)
        except sqlite3.IntegrityError:
            raise ValueError("Grade already exists")

    def update_grade(self, current_user: Principal, course_id: int, student_id: int, value: int) -> Grade:
        if current_user.role != Role.TEACHER:
            raise PermissionError()
        with open_database(self.db_path) as con:
            own = con.execute("SELECT 1 FROM course_teacher WHERE course_id=? AND teacher_id=?", (course_id, current_user.id)).fetchone()
            if not own:
                raise KeyError()
            existing = con.execute("SELECT 1 FROM grade WHERE course_id=? AND student_id=? AND teacher_id=?", (course_id, student_id, current_user.id)).fetchone()
            if not existing:
                raise KeyError()
                
        with open_database(self.db_path) as con, write_transaction(con):
            con.execute("UPDATE grade SET grade=? WHERE course_id=? AND student_id=? AND teacher_id=?", (value, course_id, student_id, current_user.id))
            return Grade(student_id=student_id, teacher_id=current_user.id, course_id=course_id, grade=value)

    def get_personal_grades(self, current_user: Principal) -> List[Grade]:
        if current_user.role != Role.STUDENT:
            raise PermissionError()
        with open_database(self.db_path) as con:
            rows = con.execute("SELECT student_id, teacher_id, course_id, grade FROM grade WHERE student_id=? ORDER BY course_id", (current_user.id,)).fetchall()
            return [Grade(student_id=r["student_id"], teacher_id=r["teacher_id"], course_id=r["course_id"], grade=r["grade"]) for r in rows]
