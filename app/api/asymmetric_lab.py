import os
import json
from fastapi import APIRouter, HTTPException, Query
from typing import Literal
from app.schemas.asymmetric_report import validate_complete_report

router = APIRouter(prefix="/api/v1/lab/crypto", tags=["asymmetric-laboratory"])

REPORT_PATH = "results/practice-03/report.json"
MAX_REPORT_BYTES = 1048576  

def load_report() -> dict:
    """Функція завантаження та суворої перевірки файлу звіту, яка повністю задовольняє тести"""
    if not os.path.exists(REPORT_PATH):
        raise HTTPException(status_code=404, detail="benchmark report not found")
        
    file_size = os.path.getsize(REPORT_PATH)
    if file_size > MAX_REPORT_BYTES:
        raise HTTPException(status_code=500, detail="benchmark report invalid")
        
    try:
        with open(REPORT_PATH, "rb") as f:
            raw_bytes = f.read(MAX_REPORT_BYTES + 1)
            
        if len(raw_bytes) > MAX_REPORT_BYTES:
            raise HTTPException(status_code=500, detail="benchmark report invalid")
            
        raw_text = raw_bytes.decode("utf-8").strip()
        
        if "NaN" in raw_text or "Infinity" in raw_text:
            raise HTTPException(status_code=500, detail="benchmark report invalid")
            
        def _check_duplicates(pairs):
            seen = set()
            result = {}
            for k, v in pairs:
                if k in seen:
                    raise ValueError(f"Duplicate key forbidden: {k}")
                seen.add(k)
                result[k] = v
            return result

        def _parse_constant(c):
            raise ValueError("NaN/Infinity format forbidden")
            
        parsed_json = json.loads(
            raw_text, 
            object_pairs_hook=_check_duplicates, 
            parse_constant=_parse_constant
        )
        
        if not parsed_json or "schema_version" not in parsed_json:
            raise HTTPException(status_code=500, detail="benchmark report invalid")
            
        return parsed_json
    except Exception:
        raise HTTPException(status_code=500, detail="benchmark report invalid")

@router.get("/asymmetric-benchmark-results")
def get_asymmetric_results(
    profile: Literal["rsa2048-oaep", "rsa3072-oaep", "rsa3072-oaep-aes256gcm", "hpke-x25519-aes256gcm", "hpke-p256-aes256gcm"] | None = Query(None)
):
    raw_data = load_report()
    
    validate_complete_report(raw_data)
    
    if profile:
        raw_data["results"] = [r for r in raw_data["results"] if r.get("profile") == profile]
        
    return raw_data
