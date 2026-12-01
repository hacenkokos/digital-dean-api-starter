import os
import csv
import json
import time
import secrets
import platform
import argparse
from statistics import median, quantiles
from uuid import uuid4

from app.security.adapters import seal_bytes, open_bytes
from app.security.nonce import NonceSequence

BACKENDS = ["cryptography", "pycryptodome"]
ALGORITHMS = {
    "AES-128-GCM": 16,
    "AES-256-GCM": 32,
    "ChaCha20-Poly1305": 32,
}
SIZES_BYTES = [1024, 65536, 1048576]  # 1 КіБ, 64 КіБ, 1 МіБ
WARMUP_OPS = 10
SERIES_OPS = 100
SERIES_COUNT = 5
CONTEXT_SIZE = 64

def measure_batch(operation, arguments):
    """Вимірювання середнього часу операції в серії (Приклад коду 8)"""
    if not arguments:
        raise ValueError("Empty batch")
    started = time.perf_counter_ns()
    for item in arguments:
        operation(*item)
    elapsed = time.perf_counter_ns() - started
    if elapsed <= 0:
        raise RuntimeError("Invalid elapsed time")
    return elapsed / len(arguments)

def summarize(series_mean_ns, size_bytes):
    """Підсумкові метрики п’яти серій (Приклад коду 9)"""
    if len(series_mean_ns) != 5:
        raise ValueError("Five series required")
    q1, _, q3 = quantiles(series_mean_ns, n=4, method="inclusive")
    typical = median(series_mean_ns)
    if typical <= 0:
        raise ValueError("Time must be positive")
    return {
        "median_ns": typical,
        "iqr_ns": q3 - q1,
        "throughput_mib_s": size_bytes * 1e9 / (2**20 * typical),
    }

def run_experiment(output_dir):
    os.makedirs(output_dir, exist_ok=True)
    run_id = str(uuid4())
    
    raw_csv_path = os.path.join(output_dir, "raw.csv")
    report_json_path = os.path.join(output_dir, "report.json")
    
    raw_rows = []
    report_results = []
    
    environment = {
        "cpu": platform.processor() or "Unknown CPU",
        "os": platform.system(),
        "os_release": platform.release(),
        "architecture": platform.machine(),
        "python_version": platform.python_version(),
        "clock_resolution_ns": time.get_clock_info("perf_counter").resolution * 1e9
    }
    
    parameters = {
        "sizes_bytes": SIZES_BYTES,
        "warmup": WARMUP_OPS,
        "series": SERIES_COUNT,
        "operations_per_series": SERIES_OPS,
        "context_size_bytes": CONTEXT_SIZE,
        "include_object_creation": True
    }

    print("🚀 Запуск криптографічного експерименту...")
    
    for size_bytes in SIZES_BYTES:
        print(f"📊 Тестування розміру повідомлення: {size_bytes} байтів...")
        plaintext = secrets.token_bytes(size_bytes)
        aad = secrets.token_bytes(CONTEXT_SIZE)
        
        for backend in BACKENDS:
            for algorithm, key_size in ALGORITHMS.items():
                
                seal_means = []
                for s_idx in range(SERIES_COUNT):
                    key = secrets.token_bytes(key_size)
                    nonces = NonceSequence(limit=WARMUP_OPS + SERIES_OPS)
                    
                    warmup_args = [(backend, algorithm, key, nonces.next(), plaintext, aad) for _ in range(WARMUP_OPS)]
                    for args in warmup_args:
                        seal_bytes(*args)
                        
                    series_args = [(backend, algorithm, key, nonces.next(), plaintext, aad) for _ in range(SERIES_OPS)]
                    
                    mean_ns = measure_batch(seal_bytes, series_args)
                    seal_means.append(mean_ns)
                    
                    raw_rows.append([
                        run_id, backend, algorithm, size_bytes, "seal", s_idx, SERIES_OPS, mean_ns * SERIES_OPS, mean_ns
                    ])
                
                seal_metrics = summarize(seal_means, size_bytes)
                report_results.append({
                    "backend": backend,
                    "algorithm": algorithm,
                    "size_bytes": size_bytes,
                    "operation": "seal",
                    "series_mean_ns": seal_means,
                    **seal_metrics
                })

                key = secrets.token_bytes(key_size)
                nonces = NonceSequence(limit=WARMUP_OPS + SERIES_OPS)
                
                warmup_envelopes = []
                for _ in range(WARMUP_OPS):
                    n = nonces.next()
                    ct, tag = seal_bytes(backend, algorithm, key, n, plaintext, aad)
                    warmup_envelopes.append((backend, algorithm, key, n, ct, tag, aad))
                    
                series_envelopes = []
                for _ in range(SERIES_OPS):
                    n = nonces.next()
                    ct, tag = seal_bytes(backend, algorithm, key, n, plaintext, aad)
                    series_envelopes.append((backend, algorithm, key, n, ct, tag, aad))
                
                open_means = []
                for s_idx in range(SERIES_COUNT):
                    for env in warmup_envelopes:
                        open_bytes(*env)
                    mean_ns = measure_batch(open_bytes, series_envelopes)
                    open_means.append(mean_ns)
                    
                    raw_rows.append([
                        run_id, backend, algorithm, size_bytes, "open", s_idx, SERIES_OPS, mean_ns * SERIES_OPS, mean_ns
                    ])
                    
                open_metrics = summarize(open_means, size_bytes)
                report_results.append({
                    "backend": backend,
                    "algorithm": algorithm,
                    "size_bytes": size_bytes,
                    "operation": "open",
                    "series_mean_ns": open_means,
                    **open_metrics
                })

    with open(raw_csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["run_id", "backend", "algorithm", "size_bytes", "operation", "series_index", "operations", "total_ns", "mean_ns"])
        writer.writerows(raw_rows)
        
    report_data = {
        "schema_version": 1,
        "run_id": run_id,
        "date": time.strftime("%Y-%m-%d %H:%M:%S"),
        "environment": environment,
        "parameters": parameters,
        "results": report_results
    }
    with open(report_json_path, "w", encoding="utf-8") as f:
        json.dump(report_data, f, indent=2, ensure_ascii=False)
        
    print(f"✅ Експеримент завершено успішно!")
    print(f"📁 Файли збережено в папці: {output_dir}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Crypto Benchmark")
    parser.add_init = True
    parser.add_argument("--output-dir", required=True, help="Директорія для збереження результатів")
    args = parser.parse_args()
    run_experiment(args.output_dir)
