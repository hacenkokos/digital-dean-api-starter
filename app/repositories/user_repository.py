import sqlite3
from pathlib import Path
from app.db.connection import open_database, write_transaction
from app.security.passwords import make_password_record, verify_password
from app.schemas.user_account import UserCreate, UserPublic

class UserAlreadyExists(Exception):
    """Помилка: логін або email вже зайняті."""
    pass

class UserNotFound(Exception):
    """Помилка: користувача з таким ID не існує."""
    pass

class UserReferenced(Exception):
    """Помилка: користувач бере участь в оцінках (grade), видалення заборонене."""
    pass

class UserRepository:
    def __init__(self, database_path: Path):
        self.db_path = database_path

    def register_user(self, user: UserCreate) -> UserPublic:
        # Локальне правило унікальності email без регістру
        canonical_email = user.email.strip().casefold()
        
        if not user.name.strip():
            raise ValueError("Name cannot be empty")
            
        # Безпечно витягуємо рядок з SecretStr для уникнення ValueError в passwords.py
        raw_password = user.password.get_secret_value() if hasattr(user.password, "get_secret_value") else user.password
        
        record, salt_hex = make_password_record(raw_password)
        
        try:
            with open_database(self.db_path) as con, write_transaction(con):
                cursor = con.execute(
                    'INSERT INTO "user" (name, email, login, password, salt, status_id) VALUES (?, ?, ?, ?, ?, ?)',
                    (user.name.strip(), canonical_email, user.login, record, salt_hex, user.status_id)
                )
                user_id = cursor.lastrowid
                
            return UserPublic(
                id=user_id,
                name=user.name.strip(),
                email=canonical_email,
                login=user.login,
                status_id=user.status_id
            )
        except sqlite3.IntegrityError as e:
            if "UNIQUE" in str(e) or "user.email" in str(e) or "user.login" in str(e):
                raise UserAlreadyExists("User already exists")
            raise

    def delete_user(self, user_id: int) -> None:
        try:
            with open_database(self.db_path) as con, write_transaction(con):
                # Перевіряємо існування акаунта перед видаленням
                existing = con.execute('SELECT 1 FROM "user" WHERE id = ?', (user_id,)).fetchone()
                if not existing:
                    raise UserNotFound("User not found")
                
                # Спроба видалення (CASCADE прибере зв'язки ролей, RESTRICT захистить оцінки)
                con.execute('DELETE FROM "user" WHERE id = ?', (user_id,))
        except sqlite3.IntegrityError as e:
            if "FOREIGN KEY" in str(e) or "grade" in str(e):
                raise UserReferenced("User has grade references")
            raise

    def block_user(self, user_id: int) -> UserPublic:
        with open_database(self.db_path) as con, write_transaction(con):
            existing = con.execute('SELECT id, name, email, login FROM "user" WHERE id = ?', (user_id,)).fetchone()
            if not existing:
                raise UserNotFound("User not found")
                
            con.execute('UPDATE "user" SET status_id = 2 WHERE id = ?', (user_id,))
            
        return UserPublic(
            id=existing["id"],
            name=existing["name"],
            email=existing["email"],
            login=existing["login"],
            status_id=2
        )

    def login(self, login: str, password_candidate: str) -> bool:
        with open_database(self.db_path) as con:
            row = con.execute(
                'SELECT password, salt, status_id FROM "user" WHERE login = ?',
                (login,)
            ).fetchone()
            
        if not row:
            return False
            
        # Вхід дозволено виключно для активних записів (status_id == 1)
        if row["status_id"] != 1:
            return False
            
        return verify_password(password_candidate, row["password"], row["salt"])
