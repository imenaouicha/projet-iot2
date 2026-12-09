"""Génère un petit jeu de flux synthétiques au format Zeek/IoT-23 pour tester la partie B
sans attendre les vraies données. À NE PAS utiliser pour les résultats du rapport."""
import argparse

import numpy as np
import pandas as pd

ap = argparse.ArgumentParser()
ap.add_argument("--n", type=int, default=200_000)
ap.add_argument("--out", default="data_demo/demo.csv.gz")
a = ap.parse_args()
rng = np.random.default_rng(42)
n = a.n

lan = [f"192.168.100.{i}" for i in range(10, 40)]
infected = lan[:4]
cnc = ["185.244.25.10", "45.77.12.9"]
internet = [f"{rng.integers(1, 223)}.{rng.integers(0, 255)}.{rng.integers(0, 255)}.{rng.integers(1, 254)}"
            for _ in range(3000)]

is_mal = rng.random(n) < 0.6
src = np.where(is_mal, rng.choice(infected, n), rng.choice(lan[4:], n))
# malveillant : scan (beaucoup de destinations) ou C&C ; bénin : quelques serveurs
scan = rng.random(n) < 0.7
dst_mal = np.where(scan, rng.choice(internet, n), rng.choice(cnc, n))
dst_ben = rng.choice(internet[:40], n)
dst = np.where(is_mal, dst_mal, dst_ben)
dport = np.where(is_mal, rng.choice([23, 2323, 80, 8080, 6667], n), rng.choice([443, 53, 123, 80], n))
ts = 1.54e9 + np.sort(rng.uniform(0, 6 * 3600, n))

df = pd.DataFrame({
    "ts": ts, "uid": [f"C{i}" for i in range(n)],
    "id.orig_h": src, "id.orig_p": rng.integers(1024, 65535, n),
    "id.resp_h": dst, "id.resp_p": dport,
    "proto": rng.choice(["tcp", "udp", "icmp"], n, p=[0.7, 0.25, 0.05]),
    "service": "-", "duration": rng.exponential(2, n).round(6),
    "orig_bytes": rng.integers(0, 5000, n), "resp_bytes": rng.integers(0, 20000, n),
    "conn_state": rng.choice(["S0", "SF", "REJ", "RSTO"], n),
    "label": np.where(is_mal, "Malicious", "Benign"),
    "detailed-label": np.where(is_mal, np.where(scan, "PartOfAHorizontalPortScan", "C&C"), "-"),
})
df.to_csv(a.out, index=False, compression="gzip")
print(f"{n} flux écrits dans {a.out} ({is_mal.mean():.0%} malveillants)")
