import os
from pathlib import Path
from app.db.connection import open_database, write_transaction
from app.db.schema import DDL_STATEMENTS, STATUS_ROWS, ROLE_ROWS

def initialize_database(database_path: str | Path) -> None:
    path = Path(database_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    
    with open_database(path) as con:
        for stmt in DDL_STATEMENTS:
            con.execute(stmt)
            
    with open_database(path) as con, write_transaction(con):
        for s_id, s_name in STATUS_ROWS:
            con.execute(
                "INSERT INTO status (id, name) VALUES (?, ?) ON CONFLICT(id) DO NOTHING",
                (s_id, s_name)
            )
        for r_id, r_name in ROLE_ROWS:
            con.execute(
                "INSERT INTO role (id, name) VALUES (?, ?) ON CONFLICT(id) DO NOTHING",
                (r_id, r_name)
            )
            
        for s_id, s_name in STATUS_ROWS:
            row = con.execute("SELECT name FROM status WHERE id = ?", (s_id,)).fetchone()
            if row is None or row["name"] != s_name:
                raise ValueError(f"Status mismatch for id {s_id}")
                
        for r_id, r_name in ROLE_ROWS:
            row = con.execute("SELECT name FROM role WHERE id = ?", (r_id,)).fetchone()
            if row is None or row["name"] != r_name:
                raise ValueError(f"Role mismatch for id {r_id}")
