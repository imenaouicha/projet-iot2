"""Fonctions communes : configuration, lecture des flux (MongoDB ou CSV), normalisation, chronomètre."""
import glob
import gzip
import os
import time
from contextlib import contextmanager

import pandas as pd
MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017")
MONGO_DB = os.getenv("MONGO_DB", "iot23_bigdata")
MONGO_COLL = os.getenv("MONGO_COLL", "conn_flows_partie_a")
NEO4J_URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD", "iot23password")
REDIS_HOST = os.getenv("REDIS_HOST", "localhost")
REDIS_PORT = int(os.getenv("REDIS_PORT", "6379"))

# nom canonique -> noms possibles dans les données de la partie A (Zeek brut ou renommé)
CANDIDATES = {
    "ts": ["ts", "timestamp"],
    "src_ip": ["id.orig_h", "src_ip", "orig_h", "id_orig_h", "source_ip"],
    "src_port": ["id.orig_p", "src_port", "orig_p", "id_orig_p"],
    "dst_ip": ["id.resp_h", "dst_ip", "resp_h", "id_resp_h", "dest_ip"],
    "dst_port": ["id.resp_p", "dst_port", "resp_p", "id_resp_p", "dest_port"],
    "proto": ["proto", "protocol"],
    "service": ["service"],
    "duration": ["duration"],
    "orig_bytes": ["orig_bytes"],
    "resp_bytes": ["resp_bytes"],
    "conn_state": ["conn_state"],
    "label": ["label"],
    "detailed_label": ["detailed-label", "detailed_label"],
    "scenario": ["scenario", "scenario_name"],
}
NA_VALUES = ["-", "(empty)", ""]
CHUNK = 200_000


def normalize(df: pd.DataFrame) -> pd.DataFrame:
    """Renomme les colonnes vers les noms canoniques, type les champs, normalise le label."""
    ren = {}
    for canon, names in CANDIDATES.items():
        for n in names:
            if n in df.columns:
                ren[n] = canon
                break
    df = df.rename(columns=ren)
    missing = [c for c in ("ts", "src_ip", "dst_ip", "label") if c not in df.columns]
    if missing:
        raise ValueError(f"Colonnes introuvables : {missing}. Colonnes vues : {list(df.columns)[:30]}. "
                         f"Adapte CANDIDATES dans common.py.")
    for c in ("src_port", "dst_port"):
        df[c] = pd.to_numeric(df.get(c), errors="coerce").fillna(0).astype("int64")
    for c in ("ts", "duration", "orig_bytes", "resp_bytes"):
        df[c] = pd.to_numeric(df.get(c), errors="coerce")
    df["orig_bytes"] = df["orig_bytes"].fillna(0)
    df["resp_bytes"] = df["resp_bytes"].fillna(0)
    df["proto"] = df.get("proto", "unknown")
    df["proto"] = df["proto"].fillna("unknown").astype(str).str.lower()
    df["label"] = df["label"].astype(str).str.lower().map(lambda s: "Malicious" if "malicious" in s else "Benign")
    df = df.dropna(subset=["ts", "src_ip", "dst_ip"])
    df = df[(df["src_ip"] != "-") & (df["dst_ip"] != "-")]
    return df


def _sniff_sep(path: str) -> str:
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", errors="replace") as f:
        header = f.readline()
    return "\t" if header.count("\t") > header.count(",") else ","


def iter_chunks(source: str = "mongo", path: str = None, limit: int = None, chunk: int = CHUNK):
    """Génère des DataFrames normalisés. source='mongo' ou 'csv' (path = fichier ou motif glob)."""
    seen = 0
    if source == "csv":
        files = sorted(glob.glob(path))
        if not files:
            raise FileNotFoundError(f"Aucun fichier pour {path}")
        for f in files:
            sep = _sniff_sep(f)
            for df in pd.read_csv(f, sep=sep, na_values=NA_VALUES, chunksize=chunk, low_memory=False):
                if "scenario" not in df.columns:
                    df["scenario"] = os.path.basename(f).split(".")[0]
                df = normalize(df)
                if limit:
                    df = df.head(limit - seen)
                seen += len(df)
                yield df
                if limit and seen >= limit:
                    return
    elif source == "mongo":
        from pymongo import MongoClient
        coll = MongoClient(MONGO_URI)[MONGO_DB][MONGO_COLL]
        cur = coll.find({}, {"_id": 0}, batch_size=10_000)
        if limit:
            cur = cur.limit(limit)
        buf = []
        for doc in cur:
            buf.append(doc)
            if len(buf) >= chunk:
                yield normalize(pd.DataFrame(buf))
                buf = []
        if buf:
            yield normalize(pd.DataFrame(buf))
    else:
        raise ValueError("source doit être 'mongo' ou 'csv'")


def load_all(source="mongo", path=None, limit=None) -> pd.DataFrame:
    parts = list(iter_chunks(source, path, limit))
    return pd.concat(parts, ignore_index=True) if parts else pd.DataFrame()


@contextmanager
def timer(store: dict, key: str):
    t0 = time.perf_counter()
    yield
    store[key] = time.perf_counter() - t0


def add_source_args(ap):
    ap.add_argument("--source", choices=["mongo", "csv"], default="csv")
    ap.add_argument("--path", default="data_demo/*.csv.gz", help="fichier(s) CSV (source=csv)")
    ap.add_argument("--limit", type=int, default=None, help="nombre max de flux lus")
