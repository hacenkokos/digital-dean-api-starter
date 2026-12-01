from uuid import UUID
from typing import Dict, Any

class SecureNoteRepository:
    def __init__(self):
        self._storage: Dict[str, Dict[str, Any]] = {}

    def save_envelope(self, student_id: UUID, note_id: UUID, envelope: Dict[str, Any]):
        envelope["student_id"] = str(student_id)
        self._storage[str(note_id)] = envelope

    def get_envelope(self, student_id: UUID, note_id: UUID) -> Dict[str, Any] | None:
        envelope = self._storage.get(str(note_id))
        if envelope and envelope["student_id"] == str(student_id):
            return envelope
        return None

secure_note_repository = SecureNoteRepository()
