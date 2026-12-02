import pandas as pd
import matplotlib.pyplot as plt
from pathlib import Path

DATA_DIR = Path("results/practice-04")
RAW_CSV = DATA_DIR / "raw.csv"
AVALANCHE_CSV = DATA_DIR / "avalanche.csv"

def generate_charts():
    if not RAW_CSV.exists() or not AVALANCHE_CSV.exists():
        print("❌ Помилка: спочатку запустіть hash_benchmark.py, щоб згенерувати CSV-файли!")
        return

    print("📊 Зчитування даних для побудови графіків...")
    
    df_raw = pd.read_csv(RAW_CSV, names=["algorithm", "mode", "payload_bytes", "series", "repeats", "elapsed_ns", "ns_per_op"])
    df_av = pd.read_csv(AVALANCHE_CSV, names=["algorithm", "trial", "bit_index", "digest_bits", "flipped_bits", "fraction"])

    DATA_DIR.mkdir(parents=True, exist_ok=True)

    print("Генерація графіка швидкодії...")
    plt.figure(figsize=(10, 6))
    
    df_grouped = df_raw.groupby(["algorithm", "mode", "payload_bytes"])["ns_per_op"].median().reset_index()
    df_grouped["throughput_mib_s"] = (df_grouped["payload_bytes"] * 1e9) / (2**20 * df_grouped["ns_per_op"])

    for algo in df_grouped["algorithm"].unique():
        df_algo = df_grouped[(df_grouped["algorithm"] == algo) & (df_grouped["mode"] == "whole")]
        plt.plot(df_algo["payload_bytes"], df_algo["throughput_mib_s"], marker='o', label=f"{algo} (whole)")
        
        df_algo_chunked = df_grouped[(df_grouped["algorithm"] == algo) & (df_grouped["mode"] == "chunked")]
        if not df_algo_chunked.empty:
            plt.plot(df_algo_chunked["payload_bytes"], df_algo_chunked["throughput_mib_s"], linestyle='--', marker='x', label=f"{algo} (chunked)")

    plt.xscale('log')  
    plt.title("Порівняльна швидкодія алгоритмів хешування\n(Умови: послідовний процес, 5 серій вимірювань, прогрів 10 ітерацій)", fontsize=11, pad=10)
    plt.xlabel("Розмір повідомлення (Байтів), логарифмічна шкала", fontsize=10)
    plt.ylabel("Пропускна здатність (МіБ/с)", fontsize=10)
    plt.grid(True, which="both", linestyle=":", alpha=0.6)
    plt.legend(bbox_to_anchor=(1.05, 1), loc='upper left', fontsize=9)
    plt.tight_layout()
    
    chart1_path = DATA_DIR / "throughput_chart.png"
    plt.savefig(chart1_path, dpi=150)
    plt.close()
    print(f"Графік швидкодії збережено: {chart1_path}")

    print("Генерація графіка лавинного ефекту...")
    plt.figure(figsize=(10, 5))

    for algo in df_av["algorithm"].unique():
        df_algo_av = df_av[df_av["algorithm"] == algo].sort_values("bit_index")
        plt.plot(df_algo_av["bit_index"], df_algo_av["fraction"], alpha=0.7, label=algo)

    plt.axhline(y=0.5, color='r', linestyle='-.', linewidth=1.2, label="Ідеальний критерій (50%)")

    plt.title("Дослідження лавинного ефекту (Avalanche Effect)\n(Умови: повідомлення 1024 Б, 100 одиничних незалежних інверсій бітів)", fontsize=11, pad=10)
    plt.xlabel("Індекс модифікованого вхідного біта (0-99)", fontsize=10)
    plt.ylabel("Частка змінених бітів результату (flipped_bits / digest_bits)", fontsize=10)
    plt.ylim(-0.05, 1.05)  
    plt.grid(True, linestyle=":", alpha=0.6)
    plt.legend(bbox_to_anchor=(1.05, 1), loc='upper left', fontsize=9)
    plt.tight_layout()

    chart2_path = DATA_DIR / "avalanche_chart.png"
    plt.savefig(chart2_path, dpi=150)
    plt.close()
    print(f"Графік лавинного ефекту збережено: {chart2_path}")

if __name__ == "__main__":
    generate_charts()
