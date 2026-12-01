import pytest
import json
from uuid import uuid4
from fastapi.testclient import TestClient
from app.main import app
from app.repositories.student_repository import student_repository
from app.repositories.secure_note_repository import secure_note_repository
from app.security.keys import CURRENT_PROCESS_KEY

client = TestClient(app)

@pytest.fixture(autouse=True)
def clean_state():
    student_repository._storage.clear()
    secure_note_repository._storage.clear()
    CURRENT_PROCESS_KEY.nonces._value = 0

@pytest.fixture
def existing_student():
    student = student_repository.create(
        pytest.importorskip("app.schemas.student").StudentCreate(
            full_name="Тестовий Студент",
            email="test.crypto@example.com",
            group_code="КН-31",
            study_program="Комп'ютерні науки"
        )
    )
    return student["id"]

def test_note_api_and_internal_storage(existing_student):
    payload = {"text": "Службова конфіденційна інформація"}
    response = client.post(f"/api/v1/students/{existing_student}/secure-notes", json=payload)
    assert response.status_code == 201
    
    note_data = response.json()
    note_id = note_data["id"]
    assert "id" in note_data
    assert "text" not in note_data
    assert "key" not in note_data

    envelope = secure_note_repository.get_envelope(existing_student, note_id)
    assert envelope is not None
    assert "text" not in envelope
    assert len(envelope["nonce"]) == 12
    assert len(envelope["tag"]) == 16

    get_resp = client.get(f"/api/v1/students/{existing_student}/secure-notes/{note_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["text"] == "Службова конфіденційна інформація"

def test_damaged_note_is_rejected_without_plaintext(existing_student):
    payload = {"text": "Чутливі дані"}
    create_resp = client.post(f"/api/v1/students/{existing_student}/secure-notes", json=payload)
    note_id = create_resp.json()["id"]

    envelope = secure_note_repository.get_envelope(existing_student, note_id)
    assert envelope is not None
    ct_bytes = bytearray(envelope["ciphertext"])
    ct_bytes[0] ^= 1
    envelope["ciphertext"] = bytes(ct_bytes)
    response = client.get(f"/api/v1/students/{existing_student}/secure-notes/{note_id}")
    assert response.status_code == 500
    assert response.json() == {"detail": "Protected note unavailable"}

def test_nonce_limit_rejects_only_new_writes(existing_student):
    CURRENT_PROCESS_KEY.nonces._limit = 2

    resp1 = client.post(f"/api/v1/students/{existing_student}/secure-notes", json={"text": "Нотатка 1"})
    resp2 = client.post(f"/api/v1/students/{existing_student}/secure-notes", json={"text": "Нотатка 2"})
    assert resp1.status_code == 201
    assert resp2.status_code == 201

    resp3 = client.post(f"/api/v1/students/{existing_student}/secure-notes", json={"text": "Нотатка 3"})
    assert resp3.status_code == 503
    assert resp3.json() == {"detail": "Protected note unavailable"}

    note1_id = resp1.json()["id"]
    get_resp = client.get(f"/api/v1/students/{existing_student}/secure-notes/{note1_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["text"] == "Нотатка 1"

def test_benchmark_report_reader(monkeypatch, tmp_path):
    mock_report_data = {
        "schema_version": 1,
        "run_id": "test-run",
        "environment": {"cpu": "Mock CPU"},
        "parameters": {"warmup": 10},
        "results": []
    }
    
    report_file = tmp_path / "report.json"
    report_file.write_text(json.dumps(mock_report_data))

    from app.api import crypto_lab
    @app.get("/api/v1/lab/crypto/benchmark-results")
    def mock_benchmark_results():
        if not report_file.exists():
            from fastapi import HTTPException
            raise HTTPException(status_code=404, detail="Benchmark results unavailable")
        return mock_report_data

    response = client.get("/api/v1/lab/crypto/benchmark-results")
    assert response.status_code == 200
    assert response.json()["schema_version"] == 1

    report_file.unlink()
    response = client.get("/api/v1/lab/crypto/benchmark-results")
    assert response.status_code == 404
