
"""Import progressif des flux IoT-23 dans Neo4j.
L'agrégation intermédiaire est stockée dans SQLite pour limiter la RAM.
"""
import argparse
import json
import os
import sqlite3
import tempfile
import time

import pandas as pd
from neo4j import GraphDatabase

from common import (
    NEO4J_PASSWORD, NEO4J_URI, NEO4J_USER,
    add_source_args, iter_chunks
)

BATCH = 1000

Q_HOSTS = """
UNWIND $rows AS r
MERGE (:Host {ip: r.ip})
"""

Q_RELS = """
UNWIND $rows AS r
MATCH (a:Host {ip: r.src}), (b:Host {ip: r.dst})
MERGE (a)-[c:COMMUNICATES_WITH {port: r.port, proto: r.proto}]->(b)
SET c.flows = r.flows,
    c.malicious_flows = r.mal,
    c.benign_flows = r.ben,
    c.label = r.label,
    c.bytes = r.bytes,
    c.first_ts = r.first_ts,
    c.last_ts = r.last_ts
"""


def create_database(path):
    """Crée la base SQLite temporaire."""
    db = sqlite3.connect(path)

    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=NORMAL")
    db.execute("PRAGMA cache_size=-30000")
    db.execute("PRAGMA temp_store=FILE")

    db.execute("""
        CREATE TABLE relations (
            src TEXT NOT NULL,
            dst TEXT NOT NULL,
            port INTEGER NOT NULL,
            proto TEXT NOT NULL,
            flows INTEGER NOT NULL,
            mal INTEGER NOT NULL,
            bytes REAL NOT NULL,
            first_ts REAL NOT NULL,
            last_ts REAL NOT NULL,
            PRIMARY KEY (src, dst, port, proto)
        ) WITHOUT ROWID
    """)

    db.execute("""
        CREATE TABLE hosts (
            ip TEXT PRIMARY KEY
        ) WITHOUT ROWID
    """)

    db.commit()
    return db


def aggregate_to_sqlite(chunks, db):
    """Agrège chaque chunk et cumule les résultats dans SQLite."""

    query = """
        INSERT INTO relations
        (src, dst, port, proto, flows, mal, bytes, first_ts, last_ts)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(src, dst, port, proto) DO UPDATE SET
            flows = flows + excluded.flows,
            mal = mal + excluded.mal,
            bytes = bytes + excluded.bytes,
            first_ts = MIN(first_ts, excluded.first_ts),
            last_ts = MAX(last_ts, excluded.last_ts)
    """

    total = 0

    for number, df in enumerate(chunks, start=1):

        if df.empty:
            continue

        df = df.assign(
            mal=(df["label"] == "Malicious").astype(int),
            bytes=df["orig_bytes"] + df["resp_bytes"]
        )

        grouped = df.groupby(
            ["src_ip", "dst_ip", "dst_port", "proto"],
            as_index=False
        ).agg(
            flows=("mal", "size"),
            mal=("mal", "sum"),
            bytes=("bytes", "sum"),
            first_ts=("ts", "min"),
            last_ts=("ts", "max")
        )

        records = [
            (
                str(r.src_ip),
                str(r.dst_ip),
                int(r.dst_port),
                str(r.proto),
                int(r.flows),
                int(r.mal),
                float(r.bytes),
                float(r.first_ts),
                float(r.last_ts)
            )
            for r in grouped.itertuples(index=False)
        ]
        
        db.executemany(query, records)

        ips = set(df["src_ip"].dropna().astype(str))
        ips.update(df["dst_ip"].dropna().astype(str))

        db.executemany(
            "INSERT OR IGNORE INTO hosts(ip) VALUES (?)",
            ((ip,) for ip in ips)
        )

        db.commit()
        total += len(df)

        print(
            f"Chunks traités : {number} | "
            f"Flux lus : {total:,} | "
            f"Relations agrégées : "
            f"{db.execute('SELECT COUNT(*) FROM relations').fetchone()[0]:,}"
        )

    return total


def run(db, reset=False):
    """Importe progressivement les hôtes et relations dans Neo4j."""

    stats = {
        "relations": db.execute(
            "SELECT COUNT(*) FROM relations"
        ).fetchone()[0]
    }

    driver = GraphDatabase.driver(
        NEO4J_URI,
        auth=(NEO4J_USER, NEO4J_PASSWORD)
    )

    try:
        with driver.session() as session:

            if reset:
                session.run("""
                    MATCH (n:Host)
                    CALL (n) {
                        DETACH DELETE n
                    } IN TRANSACTIONS OF 10000 ROWS
                """).consume()

            session.run("""
                CREATE CONSTRAINT host_ip IF NOT EXISTS
                FOR (h:Host) REQUIRE h.ip IS UNIQUE
            """).consume()

            # Import progressif des hôtes
            t0 = time.perf_counter()

            cursor = db.execute("SELECT ip FROM hosts")
            host_count = 0

            while True:
                rows = cursor.fetchmany(BATCH)
                if not rows:
                    break

                session.run(
                    Q_HOSTS,
                    rows=[{"ip": r[0]} for r in rows]
                ).consume()

                host_count += len(rows)

            stats["hosts"] = host_count
            stats["t_hosts_s"] = time.perf_counter() - t0

            # Import progressif des relations
            t1 = time.perf_counter()

            cursor = db.execute("""
                SELECT src, dst, port, proto, flows, mal,
                       bytes, first_ts, last_ts
                FROM relations
            """)

            while True:
                rows = cursor.fetchmany(BATCH)
                if not rows:
                    break

                records = []

                for r in rows:
                    flows = int(r[4])
                    mal = int(r[5])
                    ben = flows - mal

                    records.append({
                        "src": r[0],
                        "dst": r[1],
                        "port": int(r[2]),
                        "proto": r[3],
                        "flows": flows,
                        "mal": mal,
                        "ben": ben,
                        "label": (
                            "Malicious" if mal > ben else "Benign"
                        ),
                        "bytes": float(r[6]),
                        "first_ts": float(r[7]),
                        "last_ts": float(r[8])
                    })

                session.run(Q_RELS, rows=records).consume()

            stats["t_relations_s"] = time.perf_counter() - t1

    finally:
        driver.close()

    stats["t_total_s"] = (
        stats["t_hosts_s"] + stats["t_relations_s"]
    )

    return stats


if __name__ == "__main__":

    ap = argparse.ArgumentParser(description=__doc__)

    add_source_args(ap)

    ap.add_argument(
        "--reset",
        action="store_true",
        help="Vider les anciens nœuds Host avant import"
    )

    a = ap.parse_args()

    t0 = time.perf_counter()

    # SQLite temporaire : les agrégations ne restent pas toutes en RAM.
    with tempfile.TemporaryDirectory(prefix="iot23_") as tmp:

        db_path = os.path.join(tmp, "aggregation.sqlite")
        db = create_database(db_path)

        try:
            total = aggregate_to_sqlite(
                iter_chunks(a.source, a.path, a.limit),
                db
            )

            t_read = time.perf_counter() - t0

            print(
                f"\nLecture + agrégation : {t_read:.2f}s"
            )
            print(f"Flux lus : {total:,}")

            stats = run(db, a.reset)

            stats["flows_read"] = total
            stats["t_read_aggregate_s"] = t_read

            print("\nRésultats :")
            print(json.dumps(stats, indent=2))

        finally:
            db.close()
