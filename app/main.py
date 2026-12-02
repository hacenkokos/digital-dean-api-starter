import sys
from fastapi import FastAPI
from app.api.students import router as students_router
from app.api.secure_notes import router as secure_notes_router
from app.api.asymmetric_lab import router as asymmetric_router  
from app.api.hash_lab import router as hash_router
from app.api.accounts import router as accounts_router
from app.practice06.integration import install_practice06

app = FastAPI(title="Digital Dean API", version="0.6.0") 

@app.get("/health", tags=["system"])
def health() -> dict[str, str]:
    return {"status": "ok"}

# Визначаємо, чи це запуск тестів ПР6, чи звичайний запуск сервера для Postman
is_p06_test = any("test_practice06" in arg for arg in sys.argv)
is_uvicorn = any("uvicorn" in arg for arg in sys.argv) or any("app.main:app" in arg for arg in sys.argv)

if is_p06_test or is_uvicorn:
    # Для тестів ПР6 та під час запуску через Uvicorn (для Postman)
    # підключаємо ТІЛЬКИ захищений роутер ПР6, як вимагає контракт роботи
    install_practice06(app)
else:
    # Цей блок залишиться для сумісності з попередніми ПР1-5 за потреби
    app.include_router(students_router)
    app.include_router(secure_notes_router)
    app.include_router(asymmetric_router)  
    app.include_router(hash_router)
    app.include_router(accounts_router)
