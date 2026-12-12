import os
import glob
import pandas as pd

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
    "labels": {},
    "unknown_label_values": {}
}

def reset_stats():
    global _STATS
    _STATS = {
        "rows_in": 0, "rows_kept": 0, "rejected": {}, "rejected_total": 0,
        "labels": {}, "unknown_label_values": {}
    }

def get_stats():
    return _STATS

def add_source_args(ap):
    ap.add_argument("--source", choices=["csv", "mongo"], default="mongo", help="Source des données")
    ap.add_argument("--path", default="data/*.csv.gz", help="Chemin vers les fichiers CSV")
    ap.add_argument("--limit", type=int, default=None, help="Limite le nombre de lignes")
    ap.add_argument("--expect-total", type=int, default=None, help="Nombre de lignes attendu (vérification)")

def prepare_source(a):
    """Prépare la source (vérifie que les fichiers existent, etc.)"""
    if a.source == "csv":
        files = glob.glob(a.path)
        if not files:
            raise FileNotFoundError(f"Aucun fichier pour {a.path}")

def check_expected(kept, expected):
    if expected is None:
        return {"ok": True}
    return {"ok": kept == expected, "diff": kept - expected}

def mongo_count():
    from pymongo import MongoClient
    client = MongoClient(MONGO_URI)
    return client[MONGO_DB][MONGO_COLL].count_documents({})

def iter_chunks(source, path, limit=None, chunksize=50000):
    """Itère sur des chunks de données depuis un fichier CSV ou MongoDB."""
    if source == "csv":
        files = glob.glob(path)
        if not files:
            raise FileNotFoundError(f"Aucun fichier pour {path}")
            
        count = 0
        for f in files:
            for chunk in pd.read_csv(f, compression="gzip", chunksize=chunksize):
                if limit and count + len(chunk) > limit:
                    chunk = chunk.iloc[:limit - count]
                yield chunk
                count += len(chunk)
                if limit and count >= limit:
                    return
                    
    elif source == "mongo":
        from pymongo import MongoClient
        client = MongoClient(MONGO_URI)
        coll = client[MONGO_DB][MONGO_COLL]
        
        # Lecture par lots pour MongoDB (évite de tout charger en mémoire)
        batch_size = chunksize
        cursor = coll.find()
        if limit:
            cursor = cursor.limit(limit)
            
        batch = []
        for doc in cursor:
            batch.append(doc)
            if len(batch) >= batch_size:
                yield pd.DataFrame(batch)
                batch = []
        if batch:
            yield pd.DataFrame(batch)
