"""Import des flux dans Neo4j : (:Host {ip}) -[:COMMUNICATES_WITH {port, proto, flows, label, ...}]-> (:Host).

Les flux sont d'abord agrégés (src, dst, port, proto) avec pandas : on crée donc une seule relation
par couple de hôtes / port / protocole, avec le nombre de flux et le label dominant.
"""
import argparse
import json
import time

import pandas as pd
from neo4j import GraphDatabase

from common import NEO4J_PASSWORD, NEO4J_URI, NEO4J_USER, add_source_args, iter_chunks

BATCH = 5000

Q_HOSTS = "UNWIND $rows AS r MERGE (:Host {ip: r.ip})"
Q_RELS = """
UNWIND $rows AS r
MATCH (a:Host {ip: r.src}), (b:Host {ip: r.dst})
MERGE (a)-[c:COMMUNICATES_WITH {port: r.port, proto: r.proto}]->(b)
SET c.flows = r.flows, c.malicious_flows = r.mal, c.benign_flows = r.ben,
    c.label = r.label, c.bytes = r.bytes, c.first_ts = r.first_ts, c.last_ts = r.last_ts
"""


def aggregate(chunks):
    parts = []
    for df in chunks:
        df = df.assign(mal=(df["label"] == "Malicious").astype(int), tot=1,
                       bytes=df["orig_bytes"] + df["resp_bytes"])
        g = df.groupby(["src_ip", "dst_ip", "dst_port", "proto"], as_index=False).agg(
            flows=("tot", "sum"), mal=("mal", "sum"), bytes=("bytes", "sum"),
            first_ts=("ts", "min"), last_ts=("ts", "max"))
        parts.append(g)
    if not parts:
        return pd.DataFrame()
    allp = pd.concat(parts, ignore_index=True)
    g = allp.groupby(["src_ip", "dst_ip", "dst_port", "proto"], as_index=False).agg(
        flows=("flows", "sum"), mal=("mal", "sum"), bytes=("bytes", "sum"),
        first_ts=("first_ts", "min"), last_ts=("last_ts", "max"))
    g["ben"] = g["flows"] - g["mal"]
    g["label"] = (g["mal"] > g["ben"]).map({True: "Malicious", False: "Benign"})
    return g


def batches(records, n=BATCH):
    for i in range(0, len(records), n):
        yield records[i:i + n]


def run(df, reset=False):
    """Écrit le graphe agrégé. Retourne un dict de statistiques de temps."""
    stats = {"relations": int(len(df))}
    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
    with driver.session() as s:
        if reset:
            s.run("MATCH (n:Host) CALL { WITH n DETACH DELETE n } IN TRANSACTIONS OF 10000 ROWS").consume()
        s.run("CREATE CONSTRAINT host_ip IF NOT EXISTS FOR (h:Host) REQUIRE h.ip IS UNIQUE").consume()
        t0 = time.perf_counter()
        ips = pd.unique(pd.concat([df["src_ip"], df["dst_ip"]]))
        for b in batches([{"ip": ip} for ip in ips]):
            s.run(Q_HOSTS, rows=b).consume()
        stats["hosts"] = int(len(ips))
        stats["t_hosts_s"] = time.perf_counter() - t0
        t1 = time.perf_counter()
        recs = [dict(src=r.src_ip, dst=r.dst_ip, port=int(r.dst_port), proto=r.proto, flows=int(r.flows),
                     mal=int(r.mal), ben=int(r.ben), label=r.label, bytes=float(r.bytes),
                     first_ts=float(r.first_ts), last_ts=float(r.last_ts)) for r in df.itertuples()]
        for b in batches(recs):
            s.run(Q_RELS, rows=b).consume()
        stats["t_relations_s"] = time.perf_counter() - t1
    driver.close()
    stats["t_total_s"] = stats["t_hosts_s"] + stats["t_relations_s"]
    return stats


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    add_source_args(ap)
    ap.add_argument("--reset", action="store_true", help="vider les nœuds Host avant import")
    a = ap.parse_args()
    t0 = time.perf_counter()
    agg = aggregate(iter_chunks(a.source, a.path, a.limit))
    t_read = time.perf_counter() - t0
    print(f"Lecture + agrégation : {t_read:.2f}s -> {len(agg)} relations agrégées")
    st = run(agg, a.reset)
    st["t_read_aggregate_s"] = t_read
    print(json.dumps(st, indent=2))
