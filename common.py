import os
import glob
import pandas as pd
from pymongo import MongoClient

# --- MongoDB ---
MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017/")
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
        "rows_in": 0, "rows_kept": 0, "rejected": {}, "rejected_total": 0,
        "labels": {"Malicious": 0, "Benign": 0, "Unknown": 0}, "unknown_label_values": {}
    }

def get_stats():
    return _STATS

def _update_stats(df):
    """Met à jour les statistiques globales à partir d'un chunk."""
    global _STATS
    _STATS["rows_in"] += len(df)
    
    # 1. Gestion des labels
    valid_labels = {"Malicious", "Benign", "Unknown"}
    
    # On remplace les valeurs nulles ou vides par "Unknown"
    if "label" in df.columns:
        df["label"] = df["label"].fillna("Unknown").astype(str)
    else:
        df["label"] = "Unknown"

    # On cherche les labels inattendus
    unexpected = set(df["label"].unique()) - valid_labels
    for val in unexpected:
        _STATS["unknown_label_values"][val] = _STATS["unknown_label_values"].get(val, 0) + len(df[df["label"] == val])
        df.loc[df["label"] == val, "label"] = "Unknown" # On les masque en Unknown pour la suite

    # 2. Comptage des rejets (données invalides)
    # On vérifie si les colonnes essentielles existent et ne sont pas vides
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
        _STATS["rejected"]["lignes_invalides"] = _STATS["rejected"].get("lignes_invalides", 0) + rejected_count
        _STATS["rejected_total"] += rejected_count

    # 3. Lignes conservées et labels
    df_valid = df[~mask_invalid]
    _STATS["rows_kept"] += len(df_valid)
    
    for lbl, count in df_valid["label"].value_counts().items():
        _STATS["labels"][lbl] = _STATS["labels"].get(lbl, 0) + count

def add_source_args(ap):
    ap.add_argument("--source", choices=["csv", "mongo"], default="mongo", help="Source des données")
    ap.add_argument("--path", default="data/*.csv.gz", help="Chemin vers les fichiers CSV")
    ap.add_argument("--limit", type=int, default=None, help="Limite le nombre de lignes")
    # --expect-total est bien déclaré une seule fois ici
    ap.add_argument("--expect-total", type=int, default=None, help="Nombre de lignes attendu (vérification)")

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
    """Itère sur des chunks de données depuis un fichier CSV ou MongoDB."""
    # Gestion du limit=0 (qui ne doit rien lire)
    if limit is not None and limit <= 0:
        return

    if source == "csv":
        files = glob.glob(path)
        if not files:
            raise FileNotFoundError(f"Aucun fichier pour {path}")
            
        count = 0
        for f in files:
            for chunk in pd.read_csv(f, compression="gzip", chunksize=chunksize):
                if limit is not None and count + len(chunk) > limit:
                    chunk = chunk.iloc[:limit - count]
                
                _update_stats(chunk)
                yield chunk
                
                count += len(chunk)
                if limit is not None and count >= limit:
                    return
                    
    elif source == "mongo":
        client = MongoClient(MONGO_URI)
        try:
            coll = client[MONGO_DB][MONGO_COLL]
            
            # Lecture par lots pour MongoDB
            batch_size = chunksize
            cursor = coll.find()
            if limit is not None:
                cursor = cursor.limit(limit)
                
            batch = []
            count = 0
            for doc in cursor:
                batch.append(doc)
                if len(batch) >= batch_size:
                    df = pd.DataFrame(batch)
                    _update_stats(df)
                    yield df
                    count += len(df)
                    batch = []
            
            if batch:
                df = pd.DataFrame(batch)
                _update_stats(df)
                yield df
        finally:
            client.close()
