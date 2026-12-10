"""Mesures de performance partie B : temps d'ingestion et de requête dans MongoDB (lecture), Neo4j et Redis.
Les services indisponibles sont ignorés. Résultats : results/benchmark.csv et results/benchmark.md
"""
import argparse
import json
import os
import platform
import statistics
import time

import pandas as pd

import common
import neo4j_import
import neo4j_queries
import redis_counters
import redis_streams

ap = argparse.ArgumentParser()
common.add_source_args(ap)
ap.add_argument("--repeat", type=int, default=5)
ap.add_argument("--window", type=int, default=60)
ap.add_argument("--skip", nargs="*", default=[], choices=["mongo", "neo4j", "redis"])
a = ap.parse_args()
os.makedirs("results", exist_ok=True)
rows = []
unavailable = {}  # service -> message d'erreur


def add(base, op, seconds, n=None, note=""):
    rows.append({"base": base, "operation": op, "temps_s": round(seconds, 4), "n": n,
                 "debit_par_s": round(n / seconds) if n and seconds > 0 else None, "note": note})
    print(f"[{base}] {op}: {seconds:.3f}s" + (f" ({n})" if n else ""))


# lecture des données (source de référence pour toute la partie B)
t0 = time.perf_counter()
chunks = list(common.iter_chunks(a.source, a.path, a.limit))
n_flows = sum(len(c) for c in chunks)
add("source:" + a.source, "lecture + normalisation", time.perf_counter() - t0, n_flows)

if "redis" not in a.skip:
    try:
        r = redis_counters.client()
        r.ping()
        for mode in ("naive", "batch"):
            for k in r.scan_iter(match="iot:*", count=5000):
                r.delete(k)
            t0 = time.perf_counter()
            fn = redis_counters.ingest_naive if mode == "naive" else redis_counters.ingest_batch
            fn(r, iter(chunks), a.window)
            add("Redis", f"ingestion compteurs ({mode})", time.perf_counter() - t0, n_flows,
                f"fenêtre {a.window}s")
        for name, res in redis_counters.run_reads(r, a.window).items():
            ts = []
            for _ in range(a.repeat):
                t0 = time.perf_counter()
                {"flux_par_fenetre": lambda: redis_counters.flows_per_window(r, a.window),
                 "top10_src_global": lambda: redis_counters.top_ips(r, "top_src", a.window),
                 "top10_dst_global": lambda: redis_counters.top_ips(r, "top_dst", a.window),
                 "top10_src_malveillants": lambda: redis_counters.top_ips(r, "top_mal_src", a.window),
                 "ratio_malveillant": lambda: redis_counters.malicious_ratio(r, a.window)}[name]()
                ts.append(time.perf_counter() - t0)
            add("Redis", f"requête {name} (médiane)", statistics.median(ts), res["n"])
        r.delete(redis_streams.STREAM)
        for k in r.scan_iter(match="iot:live:*"):
            r.delete(k)
        r.delete("iot:alerts")
        prod = redis_streams.produce(r, iter(chunks), speed=0)
        add("Redis Streams", "XADD (rejeu sans pause)", prod["seconds"], prod["events"])
        cons = redis_streams.consume(r)
        add("Redis Streams", "XREADGROUP + XACK + compteurs", cons["seconds"], cons["events"],
            f"{cons['n_alert_sources']} sources en alerte")
    except Exception as e:  # noqa: BLE001
        print("Redis indisponible :", e)
        unavailable["redis"] = str(e)

if "neo4j" not in a.skip:
    try:
        t0 = time.perf_counter()
        agg = neo4j_import.aggregate(iter(chunks))
        add("Neo4j", "agrégation pandas (src,dst,port,proto)", time.perf_counter() - t0, n_flows,
            f"{len(agg)} relations")
        st = neo4j_import.run(agg, reset=True)
        add("Neo4j", "import nœuds Host", st["t_hosts_s"], st["hosts"])
        add("Neo4j", "import relations COMMUNICATES_WITH", st["t_relations_s"], st["relations"])
        for name, res in neo4j_queries.run_all(a.repeat, verbose=False).items():
            add("Neo4j", f"requête {name} (médiane)", res["median_s"], res["n_rows"], res["title"])
    except Exception as e:  # noqa: BLE001
        print("Neo4j indisponible :", e)
        unavailable["neo4j"] = str(e)

if "mongo" not in a.skip and a.source == "mongo":
    try:
        from pymongo import MongoClient
        coll = MongoClient(common.MONGO_URI, serverSelectionTimeoutMS=2000)[common.MONGO_DB][common.MONGO_COLL]
        t0 = time.perf_counter()
        total = coll.estimated_document_count()
        add("MongoDB", "estimated_document_count", time.perf_counter() - t0, total)
    except Exception as e:  # noqa: BLE001
        print("MongoDB indisponible :", e)
        unavailable["mongo"] = str(e)

df = pd.DataFrame(rows)
df.to_csv("results/benchmark.csv", index=False)
with open("results/benchmark.md", "w", encoding="utf-8") as f:
    f.write(f"# Benchmarks partie B ({n_flows} flux, source={a.source})\n\n")
    f.write(df.to_markdown(index=False) if hasattr(df, "to_markdown") else df.to_string(index=False))


def _ram_gb():
    try:
        with open("/proc/meminfo") as m:
            return round(int(m.readline().split()[1]) / 1024 / 1024, 1)
    except Exception:  # noqa: BLE001
        return None


summary = {
    "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    "dataset": {"source": a.source, "path": a.path if a.source == "csv" else None,
                "limit": a.limit, "n_flows": n_flows},
    "parameters": {"window_s": a.window, "repeat": a.repeat, "skip": a.skip},
    "machine": {"platform": platform.platform(), "python": platform.python_version(),
                "cpu_count": os.cpu_count(), "ram_gb": _ram_gb(), "pandas": pd.__version__},
    "unavailable_services": unavailable,
    "results": {},
}
for r_ in rows:
    summary["results"].setdefault(r_["base"], {})[r_["operation"]] = {
        k: r_[k] for k in ("temps_s", "n", "debit_par_s", "note")}
with open("results/summary.json", "w", encoding="utf-8") as f:
    json.dump(summary, f, indent=2, ensure_ascii=False, default=str)
print("\nÉcrit : results/benchmark.csv, results/benchmark.md, results/summary.json")
