
import os
import glob
import pandas as pd
from pymongo import MongoClient

# --- MongoDB ---
MONGO_URI = os.getenv("MONGO_URI", "mongodb://127.0.0.1:27017/")
MONGO_DB = os.getenv("MONGO_DB", "iot23_bigdata")
MONGO_COLL = os.getenv("MONGO_COLL", "conn_flows_partie_a")

# --- Neo4j ---
NEO4J_URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD", "iot23password")

# --- Redis ---
REDIS_HOST = os.getenv("REDIS_HOST", "localhost")
REDIS_PORT = int(os.getenv("REDIS_PORT", "6379"))

# --- Statistiques globales ---
_STATS = {
    "rows_in": 0,
    "rows_kept": 0,
    "rejected": {},
    "rejected_total": 0,
    "labels": {"Malicious": 0, "Benign": 0, "Unknown": 0},
    "unknown_label_values": {}
}


def reset_stats():
    global _STATS
    _STATS = {
        "rows_in": 0,
        "rows_kept": 0,
        "rejected": {},
        "rejected_total": 0,
        "labels": {"Malicious": 0, "Benign": 0, "Unknown": 0},
        "unknown_label_values": {}
    }


def get_stats():
    return _STATS


def normalize_flow_columns(df):
    """Ajoute les noms de colonnes attendus par Neo4j et Redis."""
    aliases = {
        "src_ip": "id_orig_h",
        "dst_ip": "id_resp_h",
        "dst_port": "id_resp_p",
    }

    for new_name, original_name in aliases.items():
        if new_name not in df.columns and original_name in df.columns:
            df[new_name] = df[original_name]

    return df


def _update_stats(df):
    global _STATS
    _STATS["rows_in"] += len(df)

    valid_labels = {"Malicious", "Benign", "Unknown"}

    if "label" in df.columns:
        df["label"] = df["label"].fillna("Unknown").astype(str)
    else:
        df["label"] = "Unknown"

    unexpected = set(df["label"].unique()) - valid_labels
    for val in unexpected:
        _STATS["unknown_label_values"][val] = (
            _STATS["unknown_label_values"].get(val, 0)
            + len(df[df["label"] == val])
        )
        df.loc[df["label"] == val, "label"] = "Unknown"

    mask_invalid = pd.Series(False, index=df.index)

    if "ts" in df.columns:
        mask_invalid |= df["ts"].isna()
    else:
        mask_invalid |= True

    if "src_ip" in df.columns:
        mask_invalid |= df["src_ip"].isna() | (df["src_ip"] == "")
    else:
        mask_invalid |= True

    if "dst_ip" in df.columns:
        mask_invalid |= df["dst_ip"].isna() | (df["dst_ip"] == "")
    else:
        mask_invalid |= True

    rejected_count = int(mask_invalid.sum())

    if rejected_count > 0:
        _STATS["rejected"]["lignes_invalides"] = (
            _STATS["rejected"].get("lignes_invalides", 0)
            + rejected_count
        )
        _STATS["rejected_total"] += rejected_count

    df_valid = df[~mask_invalid]
    _STATS["rows_kept"] += len(df_valid)

    for lbl, count in df_valid["label"].value_counts().items():
        _STATS["labels"][lbl] = _STATS["labels"].get(lbl, 0) + count


def add_source_args(ap):
    ap.add_argument(
        "--source",
        choices=["csv", "mongo"],
        default="mongo",
        help="Source des données"
    )
    ap.add_argument(
        "--path",
        default="data/*.csv.gz",
        help="Chemin vers les fichiers CSV"
    )
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--expect-total", type=int, default=None)


def prepare_source(a):
    if a.source == "csv":
        files = glob.glob(a.path)
        if not files:
            raise FileNotFoundError(f"Aucun fichier pour {a.path}")


def check_expected(kept, expected):
    if expected is None:
        return {"ok": True}
    return {"ok": kept == expected, "diff": kept - expected}


def mongo_count():
    client = MongoClient(MONGO_URI)
    try:
        return client[MONGO_DB][MONGO_COLL].count_documents({})
    finally:
        client.close()


def iter_chunks(source, path, limit=None, chunksize=50000):
    """Lit les données par lots depuis CSV ou MongoDB."""

    if limit is not None and limit <= 0:
        return

    if source == "csv":
        files = glob.glob(path)
        if not files:
            raise FileNotFoundError(f"Aucun fichier pour {path}")

        count = 0

        for file_path in files:
            for chunk in pd.read_csv(
                file_path,
                compression="gzip",
                chunksize=chunksize
            ):
                if limit is not None and count + len(chunk) > limit:
                    chunk = chunk.iloc[:limit - count]

                chunk = normalize_flow_columns(chunk)
                _update_stats(chunk)
                yield chunk

                count += len(chunk)

                if limit is not None and count >= limit:
                    return

    elif source == "mongo":
        client = MongoClient(MONGO_URI)

        try:
            coll = client[MONGO_DB][MONGO_COLL]
            cursor = coll.find({}, no_cursor_timeout=True)

            if limit is not None:
                cursor = cursor.limit(limit)

            batch = []

            try:
                for doc in cursor:
                    batch.append(doc)

                    if len(batch) >= chunksize:
                        df = normalize_flow_columns(pd.DataFrame(batch))
                        _update_stats(df)
                        yield df
                        batch = []

                if batch:
                    df = normalize_flow_columns(pd.DataFrame(batch))
                    _update_stats(df)
                    yield df

            finally:
                cursor.close()

        finally:
            client.close()
