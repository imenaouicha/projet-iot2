"""Import des flux dans Neo4j : (:Host {ip}) -[:COMMUNICATES_WITH {port, proto, flows, label, ...}]-> (:Host).

Les flux sont agrégés par chunks (src, dst, port, proto) et insérés au fur et à mesure
pour éviter de saturer la RAM sur les gros volumes (8 millions de lignes).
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
ON CREATE SET c.flows = r.flows, c.malicious_flows = r.mal, c.benign_flows = r.ben, c.bytes = r.bytes, c.first_ts = r.first_ts, c.last_ts = r.last_ts, c.label = r.label
ON MATCH SET c.flows = c.flows + r.flows, c.malicious_flows = c.malicious_flows + r.mal, c.benign_flows = c.benign_flows + r.ben, c.bytes = c.bytes + r.bytes, c.first_ts = CASE WHEN r.first_ts < c.first_ts THEN r.first_ts ELSE c.first_ts END, c.last_ts = CASE WHEN r.last_ts > c.last_ts THEN r.last_ts ELSE c.last_ts END
"""

def batches(records, n=BATCH):
    for i in range(0, len(records), n):
        yield records[i:i + n]

def run_pipeline(chunks, reset=False):
    """Traite les chunks un par un et insère dans Neo4j au fur et à mesure."""
    stats = {"relations": 0, "hosts": 0}
    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
    
    with driver.session() as s:
        if reset:
            print("Nettoyage de la base...")
            s.run("MATCH (n:Host) CALL { WITH n DETACH DELETE n } IN TRANSACTIONS OF 10000 ROWS").consume()
        s.run("CREATE CONSTRAINT host_ip IF NOT EXISTS FOR (h:Host) REQUIRE h.ip IS UNIQUE").consume()

        t_hosts = 0
        t_rels = 0
        chunk_idx = 0
        
        # On boucle sur les morceaux de 50k lignes (ou moins)
        for df in chunks:
            chunk_idx += 1
            # 1. Agrégation locale du chunk
            df = df.assign(mal=(df["label"] == "Malicious").astype(int), tot=1,
                           bytes=df["orig_bytes"] + df["resp_bytes"])
            g = df.groupby(["src_ip", "dst_ip", "dst_port", "proto"], as_index=False).agg(
                flows=("tot", "sum"), mal=("mal", "sum"), bytes=("bytes", "sum"),
                first_ts=("ts", "min"), last_ts=("ts", "max"))
            
            if g.empty:
                continue

            g["ben"] = g["flows"] - g["mal"]
            g["label"] = (g["mal"] > g["ben"]).map({True: "Malicious", False: "Benign"})
            
            # 2. Insertion des hôtes de ce chunk
            t0 = time.perf_counter()
            ips = pd.unique(pd.concat([g["src_ip"], g["dst_ip"]]))
            for b in batches([{"ip": ip} for ip in ips]):
                s.run(Q_HOSTS, rows=b).consume()
            stats["hosts"] += len(ips)
            t_hosts += time.perf_counter() - t0

            # 3. Insertion des relations de ce chunk
            t1 = time.perf_counter()
            recs = [dict(src=r.src_ip, dst=r.dst_ip, port=int(r.dst_port), proto=r.proto, 
                         flows=int(r.flows), mal=int(r.mal), ben=int(r.ben), label=r.label, 
                         bytes=float(r.bytes), first_ts=float(r.first_ts), last_ts=float(r.last_ts)) 
                    for r in g.itertuples()]
            for b in batches(recs):
                s.run(Q_RELS, rows=b).consume()
            
            stats["relations"] += len(g)
            t_rels += time.perf_counter() - t1
            
            print(f"Chunk {chunk_idx} traité | Relations ajoutées : {len(g)} | RAM libérée.")

    driver.close()
    
    stats["t_hosts_s"] = t_hosts
    stats["t_relations_s"] = t_rels
    stats["t_total_s"] = t_hosts + t_rels
    return stats

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    add_source_args(ap)
    ap.add_argument("--reset", action="store_true", help="vider les nœuds Host avant import")
    a = ap.parse_args()
    
    t0 = time.perf_counter()
    # On passe directement l'itérateur de chunks à notre pipeline
    print("Démarrage de l'import...")
    st = run_pipeline(iter_chunks(a.source, a.path, a.limit), a.reset)
    t_total = time.perf_counter() - t0
    
    st["t_read_and_total_s"] = t_total
    print("\nRésultats finaux :")
    print(json.dumps(st, indent=2))
