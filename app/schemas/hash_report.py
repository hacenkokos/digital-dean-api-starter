from datetime import datetime, timezone
import math
from typing import List, Optional, Literal
from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictBool, StrictStr
from app.security.hashing.profiles import CHECK_NAMES, PAYLOAD_SIZES, PROFILES


class BaseStrictModel(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", allow_inf_nan=False)


class ParametersSchema(BaseStrictModel):
    sizes: List[StrictInt]
    chunk_bytes: StrictInt
    warmup: StrictInt
    series: StrictInt
    repeats_small: StrictInt
    repeats_large: StrictInt
    avalanche_trials: StrictInt
    avalanche_bytes: StrictInt


class EnvironmentSchema(BaseStrictModel):
    python: StrictStr
    openssl_ssl: StrictStr
    os: StrictStr
    cpu: StrictStr
    architecture: StrictStr


class AlgorithmStatusSchema(BaseStrictModel):
    algorithm: StrictStr
    available: StrictBool
    reason: Optional[StrictStr]
    implementation: Optional[StrictStr]


class MeasurementSchema(BaseStrictModel):
    algorithm: StrictStr
    mode: Literal["whole", "chunked"]
    payload_bytes: StrictInt
    digest_bytes: StrictInt
    repeats: StrictInt
    median_ns: float = Field(gt=0)
    iqr_ns: float = Field(ge=0)
    throughput_mib_s: float = Field(gt=0)


class AvalancheSchema(BaseStrictModel):
    algorithm: StrictStr
    input_bytes: StrictInt
    trials: StrictInt
    digest_bits: StrictInt
    min_flipped_bits: StrictInt
    max_flipped_bits: StrictInt
    mean_flipped_bits: float
    mean_fraction: float


class CheckSchema(BaseStrictModel):
    algorithm: StrictStr
    name: StrictStr
    passed: StrictBool


class HashReport(BaseStrictModel):
    schema_version: int  # Handled specifically by Literal or custom check for type StrictInt = 1
    created_at: StrictStr
    source_commit: StrictStr
    parameters: ParametersSchema
    environment: EnvironmentSchema
    algorithms: List[AlgorithmStatusSchema]
    results: List[MeasurementSchema]
    avalanche: List[AvalancheSchema]
    checks: List[CheckSchema]


class HashResponse(BaseStrictModel):
    schema_version: StrictInt
    created_at: StrictStr
    source_commit: StrictStr
    parameters: ParametersSchema
    environment: EnvironmentSchema
    algorithms: List[AlgorithmStatusSchema]
    results: List[MeasurementSchema]
    avalanche: List[AvalancheSchema]
    checks: List[CheckSchema]


def validate_report(data: dict) -> HashReport:
    if "schema_version" in data and (
        isinstance(data["schema_version"], bool) or not isinstance(data["schema_version"], int)
    ):
        raise ValueError("schema_version must be strict int")
    if data.get("schema_version") != 1:
        raise ValueError("schema_version must be exactly 1")

    commit = data.get("source_commit", "")
    if (
        not isinstance(commit, str)
        or len(commit) != 40
        or not all(c in "0123456789abcdef" for c in commit)
    ):
        raise ValueError("Invalid source_commit")

    created_at = data.get("created_at", "")
    if not isinstance(created_at, str) or not (
        created_at.endswith("Z") or "+00:00" in created_at
    ):
        raise ValueError("Timestamp must explicitly be in UTC timezone")
    try:
        dt = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            raise ValueError()
    except Exception:
        raise ValueError("Invalid created_at timestamp")

    params = data.get("parameters", {})
    if params.get("sizes") != list(PAYLOAD_SIZES) or params.get("series") != 5:
        raise ValueError("Parameters mismatch constraints")

    report = HashReport(**data)

    active_algos = {}
    for algo in report.algorithms:
        if algo.algorithm in active_algos:
            raise ValueError(f"Duplicate algorithm: {algo.algorithm}")
        if algo.available:
            if algo.reason is not None or not algo.implementation:
                raise ValueError("Inconsistent status for available profile")
        else:
            if algo.algorithm not in ("md5", "sha1"):
                raise ValueError("Core algorithms cannot be marked unavailable")
            if algo.reason != "not_available_in_environment" or algo.implementation is not None:
                raise ValueError("Inconsistent legacy unavailable status")
        active_algos[algo.algorithm] = algo.available

    seen_results = set()
    for res in report.results:
        if res.algorithm not in active_algos or not active_algos[res.algorithm]:
            raise ValueError("Result populated for unavailable algorithm")
        if res.payload_bytes not in PAYLOAD_SIZES:
            raise ValueError(f"Invalid payload size: {res.payload_bytes}")

        expected_digest = PROFILES[res.algorithm].digest_bytes
        if res.digest_bytes != expected_digest:
            raise ValueError("Incorrect digest_bytes structure")

        expected_repeats = 100 if res.payload_bytes == 1048576 else 1000
        if res.repeats != expected_repeats:
            raise ValueError("Incorrect repeats constraint applied")

        expected_throughput = res.payload_bytes * 1e9 / (2**20 * res.median_ns)
        if not math.isclose(res.throughput_mib_s, expected_throughput, rel_tol=1e-5):
            raise ValueError("Throughput math mismatch from median_ns calculation")

        res_key = (res.algorithm, res.mode, res.payload_bytes)
        if res_key in seen_results:
            raise ValueError("Duplicate record in matrix detected")
        seen_results.add(res_key)

    seen_avalanche = set()
    for av in report.avalanche:
        if av.algorithm not in active_algos or not active_algos[av.algorithm]:
            raise ValueError("Avalanche populated for unavailable algorithm")

        n = 8 * PROFILES[av.algorithm].digest_bytes
        if av.digest_bits != n:
            raise ValueError("Incorrect digest_bits boundary size")

        if not (0 <= av.min_flipped_bits <= av.mean_flipped_bits <= av.max_flipped_bits <= n):
            raise ValueError("Invalid bounding sequence in flipped bits math")

        expected_fraction = av.mean_flipped_bits / n
        if not math.isclose(av.mean_fraction, expected_fraction, rel_tol=1e-5):
            raise ValueError("mean_fraction does not properly match mean_flipped_bits ratio")


        if av.algorithm in seen_avalanche:
            raise ValueError("Duplicate avalanche profile detected")
        seen_avalanche.add(av.algorithm)

    seen_checks = set()
    for ch in report.checks:
        if ch.algorithm not in active_algos or not active_algos[ch.algorithm]:
            raise ValueError("Check tracked for unavailable algorithm")
        if ch.name not in CHECK_NAMES:
            raise ValueError(f"Unknown named verification parameter: {ch.name}")

        ch_key = (ch.algorithm, ch.name)
        if ch_key in seen_checks:
            raise ValueError("Duplicate verification statement matched")
        seen_checks.add(ch_key)

    return report
