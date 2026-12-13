"""Import des flux dans Neo4j : (:Host {ip}) -[:COMMUNICATES_WITH {port, proto, flows, label, ...}]-> (:Host).

Les flux sont agrégés (src, dst, port, proto) avec pandas. L'agrégation est optimisée pour ne pas stocker
toutes les données intermédiaires en RAM (utilisation d'un dictionnaire global).
L'import est VÉRIFIÉ : les totaux lus dans Neo4j sont comparés à ceux de la source.
"""
import argparse
import json
import sys
import time

import pandas as pd
from neo4j import GraphDatabase

import common
from common import NEO4J_PASSWORD, NEO4J_URI, NEO4J_USER, add_source_args, iter_chunks

BATCH = 5000

Q_HOSTS = "UNWIND $rows AS r MERGE (:Host {ip: r.ip})"
Q_RELS = """
UNWIND $rows AS r
MATCH (a:Host {ip: r.src})
MATCH (b:Host {ip: r.dst})
MERGE (a)-[c:COMMUNICATES_WITH {port: r.port, proto: r.proto}]->(b)
SET c.flows = r.flows, c.malicious_flows = r.mal, c.benign_flows = r.ben, c.unknown_flows = r.unk,
    c.label = r.label, c.bytes = r.bytes, c.first_ts = r.first_ts, c.last_ts = r.last_ts
"""
Q_COUNT_HOSTS = "MATCH (h:Host) RETURN count(h) AS hosts"
Q_COUNT_RELS = """MATCH ()-[c:COMMUNICATES_WITH]->()
RETURN count(c) AS relations, sum(c.flows) AS flows, sum(c.malicious_flows) AS mal,
       sum(c.benign_flows) AS ben, sum(c.unknown_flows) AS unk"""
Q_BAD_LABELS = """MATCH ()-[c:COMMUNICATES_WITH]->()
WITH c, CASE WHEN c.malicious_flows >= c.benign_flows AND c.malicious_flows >= c.unknown_flows THEN 'Malicious'
             WHEN c.benign_flows >= c.unknown_flows THEN 'Benign' ELSE 'Unknown' END AS expected
WHERE c.label IS NULL OR c.label <> expected
RETURN count(c) AS n"""


def aggregate(chunks) -> pd.DataFrame:
    """Agrège les flux par (src_ip, dst_ip, dst_port, proto) sans saturer la RAM."""
    # Utilisation d'un dictionnaire global pour agréger les compteurs au fur et à mesure
    agg_dict = {}

    for df in chunks:
        if df.empty:
            continue

        # Calcul des colonnes de travail
        df = df.assign(
            mal=(df["label"] == "Malicious").astype("int64"),
            ben=(df["label"] == "Benign").astype("int64"),
            unk=(df["label"] == "Unknown").astype("int64"),
            tot=1,
            bytes=df["orig_bytes"] + df["resp_bytes"]
        )

        # Groupby local pour réduire la taille du chunk
        g = df.groupby(["src_ip", "dst_ip", "dst_port", "proto"], as_index=False).agg(
            flows=("tot", "sum"), mal=("mal", "sum"), ben=("ben", "sum"), unk=("unk", "sum"),
            bytes=("bytes", "sum"), first_ts=("ts", "min"), last_ts=("ts", "max")
        )

        # Fusion dans le dictionnaire global (optimisation mémoire)
        for row in g.itertuples(index=False):
            key = (row.src_ip, row.dst_ip, row.dst_port, row.proto)
            if key not in agg_dict:
                agg_dict[key] = [row.flows, row.mal, row.ben, row.unk, row.bytes, row.first_ts, row.last_ts]
            else:
                # Somme des flux, octets ; min des first_ts, max des last_ts
                agg_dict[key][0] += row.flows
                agg_dict[key][1] += row.mal
                agg_dict[key][2] += row.ben
                agg_dict[key][3] += row.unk
                agg_dict[key][4] += row.bytes
                agg_dict[key][5] = min(agg_dict[key][5], row.first_ts)
                agg_dict[key][6] = max(agg_dict[key][6], row.last_ts)

    # Reconstruction du DataFrame final
    if not agg_dict:
        return pd.DataFrame(columns=["src_ip", "dst_ip", "dst_port", "proto", "flows", "mal", "ben", "unk", "bytes", "first_ts", "last_ts", "label"])

    results = []
    for (src, dst, port, proto), vals in agg_dict.items():
        flows, mal, ben, unk, bts, f_ts, l_ts = vals
        # Détermination du label majoritaire (égalité : Malicious > Benign > Unknown)
        if mal >= ben and mal >= unk:
            label = "Malicious"
        elif ben >= unk:
            label = "Benign"
        else:
            label = "Unknown"
        results.append([src, dst, port, proto, flows, mal, ben, unk, bts, f_ts, l_ts, label])

    return pd.DataFrame(results, columns=["src_ip", "dst_ip", "dst_port", "proto", "flows", "mal", "ben", "unk", "bytes", "first_ts", "last_ts", "label"])


def batches(n_rows, n=BATCH):
    for i in range(0, n_rows, n):
        yield i, min(i + n, n_rows)

def connect():
    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
    driver.verify_connectivity()
    return driver

def prepare(driver, reset=False):
    with driver.session() as s:
        if reset:
            s.run("MATCH (n:Host) CALL { WITH n DETACH DELETE n } IN TRANSACTIONS OF 10000 ROWS").consume()
        s.run("CREATE CONSTRAINT host_ip IF NOT EXISTS FOR (h:Host) REQUIRE h.ip IS UNIQUE").consume()

def import_hosts(driver, df) -> dict:
    t0 = time.perf_counter()
    ips = pd.unique(pd.concat([df["src_ip"], df["dst_ip"]], ignore_index=True))
    with driver.session() as s:
        for i, j in batches(len(ips)):
            s.run(Q_HOSTS, rows=[{"ip": ip} for ip in ips[i:j]]).consume()
    return {"hosts_expected": int(len(ips)), "t_hosts_s": time.perf_counter() - t0}

def import_relations(driver, df) -> dict:
    t0 = time.perf_counter()
    with driver.session() as s:
        for i, j in batches(len(df)):
            recs = [dict(src=r.src_ip, dst=r.dst_ip, port=int(r.dst_port), proto=r.proto, flows=int(r.flows),
                         mal=int(r.mal), ben=int(r.ben), unk=int(r.unk), label=r.label, bytes=float(r.bytes),
                         first_ts=float(r.first_ts), last_ts=float(r.last_ts))
                    for r in df.iloc[i:j].itertuples(index=False)]
            s.run(Q_RELS, rows=recs).consume()
    return {"relations_expected": int(len(df)), "t_relations_s": time.perf_counter() - t0}

def verify(driver, df, reset=True, src_stats=None, expect_total=None) -> dict:
    with driver.session() as s:
        hosts_db = s.run(Q_COUNT_HOSTS).single()["hosts"]
        rel = s.run(Q_COUNT_RELS).single()
        bad_labels = s.run(Q_BAD_LABELS).single()["n"]
    
    exp = {"hosts": int(pd.unique(pd.concat([df["src_ip"], df["dst_ip"]], ignore_index=True)).size),
           "relations": int(len(df)), "flows": int(df["flows"].sum()),
           "mal": int(df["mal"].sum()), "ben": int(df["ben"].sum()), "unk": int(df["unk"].sum())}
    db = {"hosts": int(hosts_db), "relations": int(rel["relations"]), "flows": int(rel["flows"] or 0),
          "mal": int(rel["mal"] or 0), "ben": int(rel["ben"] or 0), "unk": int(rel["unk"] or 0)}
    
    checks = {
        "hosts_db == hotes_distincts_source": (db["hosts"] == exp["hosts"]) if reset else None,
        "relations_db == relations_source": (db["relations"] == exp["relations"]) if reset else None,
        "flows_db == flux_source": (db["flows"] == exp["flows"]) if reset else None,
        "malicious_db == source": (db["mal"] == exp["mal"]) if reset else None,
        "benign_db == source": (db["ben"] == exp["ben"]) if reset else None,
        "unknown_db == source": (db["unk"] == exp["unk"]) if reset else None,
        "labels_relations_coherents": bad_labels == 0,
    }
    out = {"expected_from_source": exp, "in_neo4j": db, "relations_with_wrong_label": int(bad_labels)}
    
    # Utilisation des statistiques de common.py
    if src_stats is not None:
        checks["lus == conserves + rejetes"] = (src_stats["rows_in"] == src_stats["rows_kept"] + src_stats["rejected_total"])
        checks["flux_agreges == flux_conserves"] = exp["flows"] == src_stats["rows_kept"]
        checks["flux_graphe == flux_conserves"] = (db["flows"] == src_stats["rows_kept"]) if reset else None
        out["source"] = {"rows_in": src_stats["rows_in"], "rows_kept": src_stats["rows_kept"],
                         "rejected": src_stats["rejected"], "rejected_total": src_stats["rejected_total"],
                         "labels": src_stats["labels"], "unknown_label_values": src_stats["unknown_label_values"]}
    
    if expect_total is not None:
        out["expected_total"] = common.check_expected(db["flows"], expect_total)
        checks["flux_graphe == --expect-total"] = out["expected_total"]["ok"]
        
    out["checks"] = checks
    out["ok"] = all(v is not False for v in checks.values())
    return out

def run(df, reset=False, src_stats=None, expect_total=None) -> dict:
    stats = {"relations": int(len(df))}
    driver = connect()
    try:
        prepare(driver, reset)
        stats.update(import_hosts(driver, df))
        stats["hosts"] = stats["hosts_expected"]
        stats.update(import_relations(driver, df))
        stats["verification"] = verify(driver, df, reset, src_stats, expect_total)
    finally:
        driver.close()
    stats["t_total_s"] = stats["t_hosts_s"] + stats["t_relations_s"]
    return stats

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    add_source_args(ap)
    ap.add_argument("--reset", action="store_true", help="vider les nœuds Host avant import (recommandé)")
    a = ap.parse_args()
    common.prepare_source(a)
    common.reset_stats()  # On remet les stats à zéro avant de commencer
    
    t0 = time.perf_counter()
    agg = aggregate(iter_chunks(a.source, a.path, a.limit))
    t_read = time.perf_counter() - t0
    
    src = common.get_stats()
    print(f"Lecture + agrégation : {t_read:.2f}s -> {len(agg)} relations ; {src['rows_in']} lignes lues, "
          f"{src['rows_kept']} conservées, {src['rejected_total']} rejetées {src['rejected']} ; labels {src['labels']}")
    
    st = run(agg, a.reset, src, a.expect_total)
    st["t_read_aggregate_s"] = t_read
    print(json.dumps(st, indent=2, default=str))
    if not st["verification"]["ok"]:
        print("ÉCART DÉTECTÉ : voir verification.checks", file=sys.stderr)
        sys.exit(2)
