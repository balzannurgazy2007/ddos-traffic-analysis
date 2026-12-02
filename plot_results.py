"""
Строит график трафика с подсвеченными атаками.

Запуск:
    python src/plot_results.py --windows results/windows.csv --report results/report.json \
        --out docs/traffic_plot.png
"""
import argparse
import json

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

COLORS = {"SYN flood": "#d62728", "UDP flood": "#ff7f0e", "HTTP flood": "#9467bd"}


def color_for(kind: str) -> str:
    for key, c in COLORS.items():
        if kind.startswith(key):
            return c
    return "#7f7f7f"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--windows", default="results/windows.csv")
    parser.add_argument("--report", default="results/report.json")
    parser.add_argument("--out", default="docs/traffic_plot.png")
    args = parser.parse_args()

    w = pd.read_csv(args.windows)
    with open(args.report, encoding="utf-8") as f:
        rep = json.load(f)
    win = rep["window_seconds"]

    fig, ax = plt.subplots(figsize=(11, 4.8))
    ax.plot(w["window"], w["packets"] / win, color="#1f77b4", linewidth=1.6, label="Трафик (пакетов/с)")

    seen = set()
    for e in rep["events"]:
        label = e["type"] if e["type"] not in seen else None
        seen.add(e["type"])
        ax.axvspan(e["start"], e["end"], color=color_for(e["type"]), alpha=0.22, label=label)

    ax.set_xlabel("Время, с")
    ax.set_ylabel("Пакетов в секунду")
    ax.set_title("Обнаружение DDoS-атак по скорости трафика")
    ax.grid(alpha=0.3)
    ax.legend(loc="upper right", fontsize=9)
    fig.tight_layout()
    fig.savefig(args.out, dpi=150)
    print(f"График сохранён: {args.out}")


if __name__ == "__main__":
    main()
