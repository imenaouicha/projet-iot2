"""Fonctions communes : configuration, lecture des flux (MongoDB ou CSV), normalisation, comptage des rejets.

Règles de normalisation :
  * label : 'Malicious' si le texte contient "malicious", 'Benign' s'il contient "benign", sinon 'Unknown'.
    Un label inconnu ou vide n'est JAMAIS classé Benign ; les valeurs rencontrées sont comptées (STATS).
  * ts : numérique (epoch s) ou datetime/texte ISO converti en epoch (UTC).
  * lignes rejetées (ts illisible, IP source/destination manquante) : comptées par raison dans STATS, jamais perdues en silence.
"""
import copy
import glob
import gzip
import os
import time
from contextlib import contextmanager

import numpy as np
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
LABELS = ("Malicious", "Benign", "Unknown")
ALLOW_DEMO = os.getenv("ALLOW_DEMO", "0") == "1"
_EPOCH = pd.Timestamp("1970-01-01", tz="UTC")

# ----- statistiques de lecture (remises à zéro par reset_stats) -----
STATS: dict = {}


def reset_stats():
    STATS.clear()
    STATS.update({
        "rows_in": 0,       # lignes lues (avant rejet)
        "rows_kept": 0,     # lignes conservées
        "rejected": {"ts_invalide": 0, "src_ip_manquante": 0, "dst_ip_manquante": 0},
        "labels": {lab: 0 for lab in LABELS},
        "unknown_label_values": {},   # valeurs brutes classées Unknown (20 plus fréquentes)
    })


def get_stats() -> dict:
    s = copy.deepcopy(STATS)
    s["rejected_total"] = sum(s["rejected"].values())
    return s


reset_stats()


# ----- normalisation -----
def _to_epoch(s: pd.Series) -> pd.Series:
    """Secondes epoch (float). Accepte nombres, datetime64 ou texte (ISO...) ; illisible -> NaN."""
    if pd.api.types.is_datetime64_any_dtype(s):
        return (pd.to_datetime(s, utc=True) - _EPOCH).dt.total_seconds().astype("float64")
    try:
        num = pd.to_numeric(s, errors="coerce")
    except (TypeError, ValueError):
        num = pd.Series(np.nan, index=s.index)
    bad = num.isna() & s.notna()
    if bad.any():
        dt = pd.to_datetime(s[bad], errors="coerce", utc=True)
        num = num.astype("float64")
        num[bad] = (dt - _EPOCH).dt.total_seconds()
    return num.astype("float64")


def normalize_label(s: pd.Series) -> pd.Series:
    """Malicious / Benign / Unknown. Aucune valeur inconnue n'est transformée en Benign."""
    low = s.astype("string").str.strip().str.lower()
    mal = low.str.contains("malicious", na=False).to_numpy()
    ben = low.str.contains("benign", na=False).to_numpy() & ~mal
    out = np.full(len(s), "Unknown", dtype=object)
    out[ben] = "Benign"
    out[mal] = "Malicious"
    unk = ~(mal | ben)
    if unk.any():
        vc = low[unk].fillna("<vide>").value_counts().head(20)
        seen = STATS["unknown_label_values"]
        for val, c in vc.items():
            seen[str(val)] = seen.get(str(val), 0) + int(c)
    return pd.Series(out, index=s.index)


def _col(df, name, default):
    return df[name] if name in df.columns else pd.Series(default, index=df.index)


def normalize(df: pd.DataFrame) -> pd.DataFrame:
    """Renomme vers les noms canoniques, type les champs, normalise le label, compte les rejets."""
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
    n_in = len(df)
    df["ts"] = _to_epoch(df["ts"])
    src = df["src_ip"].astype("string").str.strip().fillna("-")
    dst = df["dst_ip"].astype("string").str.strip().fillna("-")
    ok_ts = df["ts"].notna().to_numpy()
    ok_src = ((src != "-") & (src != "")).to_numpy(dtype=bool)
    ok_dst = ((dst != "-") & (dst != "")).to_numpy(dtype=bool)
    rej = STATS["rejected"]
    rej["ts_invalide"] += int((~ok_ts).sum())
    rej["src_ip_manquante"] += int((ok_ts & ~ok_src).sum())
    rej["dst_ip_manquante"] += int((ok_ts & ok_src & ~ok_dst).sum())
    df["src_ip"], df["dst_ip"] = src, dst
    df = df.loc[ok_ts & ok_src & ok_dst].copy()
    df["src_ip"] = df["src_ip"].astype(str)
    df["dst_ip"] = df["dst_ip"].astype(str)

    for c in ("src_port", "dst_port"):
        df[c] = pd.to_numeric(_col(df, c, 0), errors="coerce").fillna(0).astype("int64")
    df["duration"] = pd.to_numeric(_col(df, "duration", np.nan), errors="coerce")
    for c in ("orig_bytes", "resp_bytes"):
        df[c] = pd.to_numeric(_col(df, c, 0), errors="coerce").fillna(0)
    df["proto"] = _col(df, "proto", "unknown").fillna("unknown").astype(str).str.lower()
    df["label"] = normalize_label(df["label"])

    STATS["rows_in"] += n_in
    STATS["rows_kept"] += len(df)
    for lab, c in df["label"].value_counts().items():
        STATS["labels"][lab] += int(c)
    return df


# ----- lecture -----
def _sniff_sep(path: str) -> str:
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", errors="replace") as f:
        header = f.readline()
    return "\t" if header.count("\t") > header.count(",") else ","


def _guard(source: str, path):
    if source == "csv":
        if not path:
            raise ValueError("--path est requis avec --source csv")
        if "data_demo" in str(path).replace("\\", "/") and not ALLOW_DEMO:
            raise ValueError("Données de démo synthétiques refusées (elles ne doivent jamais alimenter le rapport). "
                             "Utilise --source mongo, ou --allow-demo pour un simple essai.")


def mongo_collection():
    from pymongo import MongoClient
    return MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)[MONGO_DB][MONGO_COLL]


def mongo_count() -> int:
    """Nombre de documents de la collection (métadonnées, rapide)."""
    return int(mongo_collection().estimated_document_count())


def iter_chunks(source: str = "mongo", path: str = None, limit: int = None, chunk: int = CHUNK,
                sort_ts: bool = False):
    """Génère des DataFrames normalisés.
    source='mongo' (données réelles de la partie A) ou 'csv' (path = fichier ou motif glob).
    sort_ts : (mongo) trie par timestamp côté serveur (allow_disk_use) pour un rejeu chronologique."""
    _guard(source, path)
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
        coll = mongo_collection()
        if coll.estimated_document_count() == 0:
            raise ValueError(f"Collection {MONGO_DB}.{MONGO_COLL} vide ou absente ({MONGO_URI}) : "
                             f"aucune donnée réelle à traiter.")
        cur = coll.find({}, {"_id": 0}, batch_size=10_000, no_cursor_timeout=True)
        if sort_ts:
            cur = cur.sort(CANDIDATES["ts"][0], 1).allow_disk_use(True)
        if limit:
            cur = cur.limit(limit)
        buf = []
        try:
            for doc in cur:
                buf.append(doc)
                if len(buf) >= chunk:
                    yield normalize(pd.DataFrame(buf))
                    buf = []
            if buf:
                yield normalize(pd.DataFrame(buf))
        finally:
            cur.close()
    else:
        raise ValueError("source doit être 'mongo' ou 'csv'")


def load_all(source="mongo", path=None, limit=None) -> pd.DataFrame:
    parts = list(iter_chunks(source, path, limit))
    return pd.concat(parts, ignore_index=True) if parts else pd.DataFrame()


@contextmanager
def timer(store: dict, key: str):
    t0 = time.perf_counter()
    try:
        yield
    finally:
        store[key] = time.perf_counter() - t0


# ----- arguments communs -----
def add_source_args(ap):
    ap.add_argument("--source", choices=["mongo", "csv"], default="mongo",
                    help="mongo = données réelles de la partie A (défaut) ; csv pour des fichiers .csv.gz")
    ap.add_argument("--path", default=None, help="fichier(s) CSV (source=csv)")
    ap.add_argument("--limit", type=int, default=None, help="nombre max de flux lus")
    ap.add_argument("--expect-total", type=int, default=None,
                    help="nombre de flux attendu : le script VÉRIFIE l'égalité et signale tout écart (ne modifie rien)")
    ap.add_argument("--allow-demo", action="store_true", help="autoriser data_demo/ (essais uniquement)")


def prepare_source(a):
    """À appeler après parse_args : applique --allow-demo, valide la source, remet les statistiques à zéro."""
    global ALLOW_DEMO
    if getattr(a, "allow_demo", False):
        ALLOW_DEMO = True
    _guard(a.source, a.path)
    reset_stats()


def check_expected(got: int, expected) -> dict:
    """Compare un total à la valeur attendue sans jamais l'ajuster."""
    if expected is None:
        return {"expected": None, "got": got, "ok": None}
    return {"expected": expected, "got": got, "ok": got == expected, "diff": got - expected}
