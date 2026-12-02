import sys
import os
import sqlite3
from pathlib import Path
from app.db.initialize import initialize_database
from app.schemas.user_account import UserCreate
from app.repositories.user_repository import UserRepository
from app.db.connection import open_database, write_transaction
from app.security.passwords import make_password_record

DB_FILE = Path("var/digital-dean.sqlite3")
PASSWORD = "Learning only 06!"  

def force_refresh_account(db_path: Path, user_in: UserCreate, role_name: str):
    record, salt_hex = make_password_record(PASSWORD)
    canonical_email = user_in.email.strip().casefold()
    
    with open_database(db_path) as con, write_transaction(con):
        con.execute('DELETE FROM "user" WHERE login=?', (user_in.login,))
        
        cursor = con.execute(
            'INSERT INTO "user" (name, email, login, password, salt, status_id) VALUES (?, ?, ?, ?, ?, 1)',
            (user_in.name, canonical_email, user_in.login, record, salt_hex)
        )
        user_id = cursor.lastrowid
        
        role_row = con.execute("SELECT id FROM role WHERE name=?", (role_name,)).fetchone()
        if role_row:
            con.execute("DELETE FROM user_role WHERE user_id=?", (user_id,))
            con.execute(
                "INSERT INTO user_role (user_id, role_id) VALUES (?, ?)",
                (user_id, role_row["id"])
            )

def run_bootstrap():
    if DB_FILE.exists():
        try:
            os.remove(DB_FILE)
        except Exception:
            pass
            
    print("Инициализация новой чистой базы данных SQLite...")
    initialize_database(DB_FILE)
    
    from app.practice06.migration import migrate_database
    print("Выполнение миграции таблиц ПР6...")
    migrate_database(DB_FILE)

    print("Создание свежих акаунтов для Postman со статусом active...")
    accounts = {
        "lab_admin": "admin",
        "lab_manager": "manager",
        "lab_teacher_a": "teacher",
        "lab_teacher_b": "teacher",
        "lab_student_a": "student",
        "lab_student_b": "student"
    }

    for login, role in accounts.items():
        user_data = UserCreate(
            name=f"Lab {role}",
            email=f"{login}@example.com",
            login=login,
            password=PASSWORD,
            status_id=1
        )
        force_refresh_account(DB_FILE, user_data, role)
    
    print("База данных полностью пересоздана и готова к Postman!")

if __name__ == "__main__":
    run_bootstrap()
