"""
Генератор СИНТЕТИЧЕСКИХ сетевых логов для учебного проекта.

Скрипт НЕ отправляет никакой трафик в сеть. Он только записывает CSV-файл,
в котором есть нормальный трафик и три сценария DDoS-атак:
  - SYN flood   (много SYN-пакетов на порт 443 с множества IP)
  - UDP flood   (поток UDP-пакетов на порт 53 с множества IP)
  - HTTP flood  (много запросов на порт 80 с небольшого числа IP)

Формат CSV: timestamp,src_ip,dst_ip,dst_port,protocol,flags,bytes,label
label нужен только для проверки точности детектора (0 - норма, 1 - атака).

Запуск:
    python src/generate_logs.py --out data/traffic.csv --seed 42
"""
import argparse
import csv
import random

SERVER_IP = "10.0.0.10"
DURATION = 600  # секунд (10 минут)


def rand_ip(rng, prefix=None):
    if prefix:
        return f"{prefix}.{rng.randint(1, 254)}"
    return f"{rng.randint(11, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"


def generate(seed: int):
    rng = random.Random(seed)
    rows = []

    # ---- нормальный трафик: ~200 постоянных клиентов ----
    clients = [rand_ip(rng, "192.168.1") for _ in range(60)] + [rand_ip(rng) for _ in range(140)]
    for t in range(DURATION):
        n = rng.randint(15, 35)  # пакетов в секунду
        for _ in range(n):
            ip = rng.choice(clients)
            port, proto, flags = rng.choice(
                [(443, "TCP", "ACK"), (443, "TCP", "PSH-ACK"), (80, "TCP", "ACK"), (53, "UDP", "-")]
            )
            rows.append((t + rng.random(), ip, SERVER_IP, port, proto, flags,
                         rng.randint(60, 1200), 0))

    # ---- атака 1: SYN flood, 120-200 с, 400 разных IP (спуфинг) ----
    for t in range(120, 200):
        for _ in range(rng.randint(600, 900)):
            rows.append((t + rng.random(), rand_ip(rng), SERVER_IP, 443, "TCP", "SYN",
                         rng.randint(40, 60), 1))

    # ---- атака 2: UDP flood, 300-360 с ----
    for t in range(300, 360):
        for _ in range(rng.randint(500, 800)):
            rows.append((t + rng.random(), rand_ip(rng), SERVER_IP, 53, "UDP", "-",
                         rng.randint(500, 1400), 1))

    # ---- атака 3: HTTP flood, 450-520 с, всего 8 IP-ботов ----
    bots = [rand_ip(rng) for _ in range(8)]
    for t in range(450, 520):
        for _ in range(rng.randint(250, 400)):
            rows.append((t + rng.random(), rng.choice(bots), SERVER_IP, 80, "TCP", "PSH-ACK",
                         rng.randint(200, 600), 1))

    rows.sort(key=lambda r: r[0])
    return rows


def main():
    parser = argparse.ArgumentParser(description="Генератор синтетических логов трафика")
    parser.add_argument("--out", default="data/traffic.csv")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    rows = generate(args.seed)
    with open(args.out, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["timestamp", "src_ip", "dst_ip", "dst_port", "protocol", "flags", "bytes", "label"])
        for r in rows:
            w.writerow([f"{r[0]:.3f}", *r[1:]])
    print(f"Записано {len(rows)} пакетов в {args.out}")


if __name__ == "__main__":
    main()
