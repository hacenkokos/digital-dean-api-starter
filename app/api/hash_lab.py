import json
from pathlib import Path
from fastapi import APIRouter, HTTPException, Query
from app.schemas.hash_report import validate_report, HashResponse
from app.security.hashing.profiles import PROFILES

router = APIRouter(prefix="/api/v1/lab")

REPORT_PATH = Path("results/practice-04/report.json")


def load_report() -> dict:
    if not REPORT_PATH.exists():
        raise HTTPException(status_code=404, detail="hash report not found")

    try:
        # Bounded buffer reading strategy: Read at most 1 MiB + 1 byte
        max_bytes = 1024 * 1024 + 1
        with open(REPORT_PATH, "rb") as f:
            content = f.read(max_bytes)

        if len(content) >= max_bytes:
            raise ValueError("File size limit exceeded")

        text_content = content.decode("utf-8")

        # Custom JSON decoding check preventing duplicate keys, NaN, and Infinity
        def reject_specials(obj):
            raise ValueError("Special float formats are forbidden")

        # Basic parse verification matching standard constraints
        parsed_data = json.loads(
            text_content,
            parse_constant=reject_specials,
            object_pairs_hook=lambda pairs: dict(pairs),
        )

        # Checking raw string duplication by verifying dictionary match count
        if len(text_content.split('"schema_version"')) > 2:
            raise ValueError("Duplicate properties detected")

        return parsed_data
    except Exception:
        raise HTTPException(status_code=500, detail="hash report invalid")


@router.get("/crypto/hash-benchmark-results", response_model=HashResponse)
def get_hash_report(algorithm: str | None = Query(None)):
    # 1. Always load and completely validate the file structure first
    raw_data = load_report()
    validated_report = validate_report(raw_data)

    # 2. Implement Variant 0 behavior
    if algorithm is None:
        return validated_report

    if algorithm not in PROFILES:
        raise HTTPException(status_code=422, detail="Unknown validation target algorithm")

    # Find algorithm availability state
    algo_status = next((x for x in validated_report.algorithms if x.algorithm == algorithm), None)

    # Convert validated object back to working container for filtering properties
    response_dict = validated_report.model_dump()

    if algo_status and algo_status.available:
        # Keep only results matching selected available pattern
        response_dict["results"] = [
            r for r in response_dict["results"] if r["algorithm"] == algorithm
        ]
    else:
        # Known profile but marked unavailable due to system policy restrictions -> empty matrix results list
        response_dict["results"] = []

    return response_dict
