"""
Простой детектор DDoS-атак по CSV-логам трафика.

Как работает (два независимых метода):
  1. Порог по скорости: если в окне WINDOW секунд общее число пакетов больше
     среднего "фонового" уровня больше чем на K стандартных отклонений
     (метод z-score с медианой и MAD - устойчив к самим выбросам), окно
     помечается как аномальное.
  2. Анализ окна: для аномального окна считаются
       - доля SYN-пакетов,
       - доля UDP-пакетов,
       - число уникальных IP,
       - топ-IP по числу пакетов,
     и по ним определяется тип атаки.

Запуск:
    python src/detector.py --input data/traffic.csv --report results/report.json
"""
import argparse
import json
import os
from collections import Counter

import pandas as pd

WINDOW = 5      # секунд в одном окне
Z_THRESHOLD = 6  # насколько сильно окно должно выбиваться из нормы


def load(path: str) -> pd.DataFrame:
    df = pd.read_csv(path)
    df["window"] = (df["timestamp"] // WINDOW).astype(int) * WINDOW
    return df


def robust_z(series: pd.Series) -> pd.Series:
    """z-score на основе медианы и MAD: не ломается от самих атак."""
    median = series.median()
    mad = (series - median).abs().median()
    scale = 1.4826 * mad if mad > 0 else 1.0
    return (series - median) / scale


def classify(win_df: pd.DataFrame) -> str:
    n = len(win_df)
    syn_share = (win_df["flags"] == "SYN").mean()
    udp_share = (win_df["protocol"] == "UDP").mean()
    # доля трафика, которую дают 10 самых активных IP
    top10_share = win_df["src_ip"].value_counts().head(10).sum() / n

    if syn_share > 0.5:
        return "SYN flood"
    if udp_share > 0.6:
        return "UDP flood"
    if top10_share > 0.5:
        return "HTTP flood (мало IP, много запросов)"
    return "Неизвестная аномалия"


def detect(df: pd.DataFrame):
    per_window = df.groupby("window").size().rename("packets").to_frame()
    per_window["z"] = robust_z(per_window["packets"])
    per_window["anomaly"] = per_window["z"] > Z_THRESHOLD

    events = []
    current = None
    for w, row in per_window.iterrows():
        if row["anomaly"]:
            win_df = df[df["window"] == w]
            kind = classify(win_df)
            top = win_df["src_ip"].value_counts().head(3)
            if current and current["type"] == kind and w - current["end"] <= WINDOW:
                current["end"] = w + WINDOW
                current["peak_pps"] = max(current["peak_pps"], round(row["packets"] / WINDOW))
                current["packets"] += int(row["packets"])
            else:
                if current:
                    events.append(current)
                current = {
                    "type": kind,
                    "start": int(w),
                    "end": int(w + WINDOW),
                    "peak_pps": round(row["packets"] / WINDOW),
                    "packets": int(row["packets"]),
                    "unique_ips": int(win_df["src_ip"].nunique()),
                    "top_sources": {ip: int(c) for ip, c in top.items()},
                }
    if current:
        events.append(current)
    return per_window, events


def evaluate(df: pd.DataFrame, per_window: pd.DataFrame) -> dict:
    """Сравнение с эталонной разметкой label (только для оценки качества)."""
    truth = df.groupby("window")["label"].max().reindex(per_window.index).fillna(0).astype(bool)
    pred = per_window["anomaly"]
    tp = int((truth & pred).sum())
    fp = int((~truth & pred).sum())
    fn = int((truth & ~pred).sum())
    tn = int((~truth & ~pred).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"TP": tp, "FP": fp, "FN": fn, "TN": tn,
            "precision": round(precision, 3), "recall": round(recall, 3), "f1": round(f1, 3)}


def main():
    parser = argparse.ArgumentParser(description="Детектор DDoS по логам трафика")
    parser.add_argument("--input", default="data/traffic.csv")
    parser.add_argument("--report", default="results/report.json")
    parser.add_argument("--windows-csv", default="results/windows.csv")
    args = parser.parse_args()

    os.makedirs(os.path.dirname(args.report) or ".", exist_ok=True)
    df = load(args.input)
    per_window, events = detect(df)
    metrics = evaluate(df, per_window) if "label" in df.columns else {}

    per_window.to_csv(args.windows_csv)
    with open(args.report, "w", encoding="utf-8") as f:
        json.dump({"window_seconds": WINDOW, "z_threshold": Z_THRESHOLD,
                   "events": events, "metrics": metrics}, f, ensure_ascii=False, indent=2)

    print(f"Всего пакетов: {len(df)}, окон: {len(per_window)}")
    print(f"Найдено атак: {len(events)}")
    for e in events:
        print(f"  [{e['start']:>4}-{e['end']:>4} c] {e['type']:<40} "
              f"пик ~{e['peak_pps']} пакетов/с, уникальных IP: {e['unique_ips']}")
    if metrics:
        print("Метрики:", metrics)


if __name__ == "__main__":
    main()
