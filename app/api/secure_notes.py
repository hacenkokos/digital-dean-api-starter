from fastapi import APIRouter, HTTPException, status
from uuid import UUID, uuid4
from app.schemas.secure_note import NoteCreate, NoteRead, NoteWithText, NoteUpdate
from app.repositories.secure_note_repository import secure_note_repository
from app.repositories.student_repository import student_repository
from app.security.keys import CURRENT_PROCESS_KEY
from app.security.context import note_aad
from app.security.adapters import seal_bytes, open_bytes, CiphertextError

router = APIRouter(prefix="/api/v1/students/{student_id}/secure-notes", tags=["secure-notes"])

def _check_student(student_id: UUID):
    if not student_repository.get_by_id(student_id):
        raise HTTPException(status_code=404, detail="Student not found")

@router.post("", response_model=NoteRead, status_code=status.HTTP_201_CREATED)
def create_note(student_id: UUID, note_in: NoteCreate):
    _check_student(student_id)
    
    note_id = uuid4()
    algorithm = "AES-256-GCM"
    backend = "cryptography"
    
    try:
        nonce = CURRENT_PROCESS_KEY.nonces.next()
    except RuntimeError:
        raise HTTPException(status_code=503, detail="Protected note unavailable")

    aad = note_aad(student_id, note_id, algorithm, CURRENT_PROCESS_KEY.key_id)
    
    ct, tag = seal_bytes(
        backend=backend,
        algorithm=algorithm,
        key=CURRENT_PROCESS_KEY.key,
        nonce=nonce,
        data=note_in.text.encode("utf-8"),
        aad=aad
    )
    
    envelope = {
        "version": 1,
        "student_id": student_id,
        "note_id": note_id,
        "algorithm": algorithm,
        "backend": backend,
        "key_id": CURRENT_PROCESS_KEY.key_id,
        "nonce": nonce,
        "ciphertext": ct,
        "tag": tag
    }
    
    secure_note_repository.save_envelope(student_id, note_id, envelope)
    return {"id": note_id, "student_id": student_id, "algorithm": algorithm}

@router.get("/{note_id}", response_model=NoteWithText)
def get_note(student_id: UUID, note_id: UUID):
    _check_student(student_id)
    
    envelope = secure_note_repository.get_envelope(student_id, note_id)
    if not envelope:
        raise HTTPException(status_code=404, detail="Secure note not found")
        
    if envelope["key_id"] != CURRENT_PROCESS_KEY.key_id:
        raise HTTPException(status_code=500, detail="Protected note unavailable")
        
    aad = note_aad(student_id, note_id, envelope["algorithm"], envelope["key_id"])
    
    try:
        decrypted_bytes = open_bytes(
            backend=envelope["backend"],
            algorithm=envelope["algorithm"],
            key=CURRENT_PROCESS_KEY.key,
            nonce=envelope["nonce"],
            ct=envelope["ciphertext"],
            tag=envelope["tag"],
            aad=aad
        )
        return {
            "id": note_id,
            "student_id": student_id,
            "algorithm": envelope["algorithm"],
            "text": decrypted_bytes.decode("utf-8")
        }
    except CiphertextError:
        raise HTTPException(status_code=500, detail="Protected note unavailable")

@router.patch("/{note_id}", response_model=NoteRead)
def update_note(student_id: UUID, note_id: UUID, note_in: NoteUpdate):
    _check_student(student_id)
    
    envelope = secure_note_repository.get_envelope(student_id, note_id)
    if not envelope:
        raise HTTPException(status_code=404, detail="Secure note not found")

    try:
        new_nonce = CURRENT_PROCESS_KEY.nonces.next()
    except RuntimeError:
        raise HTTPException(status_code=503, detail="Protected note unavailable")

    aad = note_aad(student_id, note_id, envelope["algorithm"], envelope["key_id"])
    
    ct, tag = seal_bytes(
        backend=envelope["backend"],
        algorithm=envelope["algorithm"],
        key=CURRENT_PROCESS_KEY.key,
        nonce=new_nonce,
        data=note_in.text.encode("utf-8"),
        aad=aad
    )
    
    envelope["nonce"] = new_nonce
    envelope["ciphertext"] = ct
    envelope["tag"] = tag
    
    secure_note_repository.save_envelope(student_id, note_id, envelope)
    return {"id": note_id, "student_id": student_id, "algorithm": envelope["algorithm"]}
