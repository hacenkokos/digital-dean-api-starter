import sqlite3
from pathlib import Path
from app.db.connection import open_database, write_transaction

def migrate_database(database_path: str | Path) -> None:
    path = Path(database_path)
    if not path.exists() or path.stat().st_size == 0:
        raise ValueError("Database file does not exist or empty")

    with open_database(path) as con:
        bad_users = con.execute(
            "SELECT user_id FROM user_role GROUP BY user_id HAVING count(role_id) > 1"
        ).fetchall()
        if bad_users:
            raise ValueError("Migration rejected: duplicate user roles found")

    with open_database(path) as con, write_transaction(con):
        con.execute("""
            CREATE TABLE IF NOT EXISTS course_teacher (
                course_id INTEGER NOT NULL,
                teacher_id INTEGER NOT NULL,
                PRIMARY KEY (course_id, teacher_id),
                FOREIGN KEY (course_id) REFERENCES course(id) ON DELETE CASCADE,
                FOREIGN KEY (teacher_id) REFERENCES "user"(id) ON DELETE RESTRICT
            );
        """)
        con.execute("""
            CREATE TABLE IF NOT EXISTS course_student (
                course_id INTEGER NOT NULL,
                student_id INTEGER NOT NULL,
                PRIMARY KEY (course_id, student_id),
                FOREIGN KEY (course_id) REFERENCES course(id) ON DELETE CASCADE,
                FOREIGN KEY (student_id) REFERENCES "user"(id) ON DELETE RESTRICT
            );
        """)
        con.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_p06_user_one_role ON user_role(user_id);")
