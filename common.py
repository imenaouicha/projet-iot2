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


def add_source_args(ap):
    """Ajoute les arguments --source, --path et --limit à un parser argparse."""
    ap.add_argument("--source", choices=["csv", "mongo"], default="mongo", help="Source des données")
    ap.add_argument("--path", default="data/*.csv.gz", help="Chemin vers les fichiers CSV")
    ap.add_argument("--limit", type=int, default=None, help="Limite le nombre de lignes")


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
        cursor = coll.find()
        if limit:
            cursor = cursor.limit(limit)
            
        df = pd.DataFrame(list(cursor))
        for i in range(0, len(df), chunksize):
            yield df.iloc[i:i + chunksize]
