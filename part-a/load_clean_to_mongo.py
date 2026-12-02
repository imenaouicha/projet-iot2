import csv
import os
import time
from pathlib import Path
from pymongo import MongoClient

CLEAN_DIR = Path(r"C:\ProjetBigData\data_clean")
MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017/")
DB_NAME = "iot23_bigdata"
COLLECTION_NAME = "conn_flows"
BATCH_SIZE = 10000

INT_COLS = {
    "id_orig_p", "id_resp_p", "orig_bytes", "resp_bytes",
    "missed_bytes", "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes"
}
FLOAT_COLS = {"ts", "duration"}


def cast_value(key: str, raw_val):
    if raw_val is None or str(raw_val).strip() == "":
        return None
    s = str(raw_val).strip()
    if key in INT_COLS:
        try:
            return int(s)
        except ValueError:
            try:
                return int(float(s))
            except ValueError:
                return s
    if key in FLOAT_COLS:
        try:
            return float(s)
        except ValueError:
            return s
    return s


def main():
    csv_files = sorted(CLEAN_DIR.glob("*.csv"))
    if not csv_files:
        print("Aucun fichier CSV trouvé dans", CLEAN_DIR)
        return

    client = MongoClient(MONGO_URI)
    collection = client[DB_NAME][COLLECTION_NAME]

    # Réinitialise la collection pour éviter les doublons d'anciens chargements
    collection.delete_many({})
    print(f"Collection {DB_NAME}.{COLLECTION_NAME} vidée avant rechargement propre.")

    total_inserted = 0
    t_ingest_start = time.perf_counter()

    for csv_path in csv_files:
        batch = []
        file_inserted = 0
        t_file_start = time.perf_counter()

        with csv_path.open("r", encoding="utf-8", errors="replace") as f:
            reader = csv.DictReader(f)
            for row in reader:
                doc = {}
                for col, val in row.items():
                    key = col.replace(".", "_").replace("-", "_")
                    doc[key] = cast_value(key, val)

                # Garantit la présence explicite des 3 champs de provenance
                doc["scenario"] = doc.get("scenario") or csv_path.stem
                doc["source_file"] = doc.get("source_file") or f"{csv_path.stem}.labeled"
                doc["doc_hash"] = doc.get("doc_hash")

                batch.append(doc)
                if len(batch) >= BATCH_SIZE:
                    collection.insert_many(batch, ordered=False)
                    file_inserted += len(batch)
                    batch = []

        if batch:
            collection.insert_many(batch, ordered=False)
            file_inserted += len(batch)

        file_elapsed = time.perf_counter() - t_file_start
        total_inserted += file_inserted
        print(f"[OK] {csv_path.name} -> {file_inserted} documents insérés en {file_elapsed:.2f} s")

    ingest_elapsed = time.perf_counter() - t_ingest_start
    throughput = total_inserted / ingest_elapsed if ingest_elapsed > 0 else 0
    print(f"Temps total d'ingestion : {ingest_elapsed:.2f} s ({throughput:.0f} docs/s)")

    # Création des index
    print("Création des index...")
    t_idx_start = time.perf_counter()
    collection.create_index("label")
    collection.create_index("detailed_label")
    collection.create_index("scenario")
    collection.create_index("source_file")
    collection.create_index("doc_hash", unique=True)
    collection.create_index("proto")
    collection.create_index("id_orig_h")
    idx_elapsed = time.perf_counter() - t_idx_start
    print(f"Index créés en {idx_elapsed:.2f} s.")

    print(f"Terminé : {total_inserted} documents dans {DB_NAME}.{COLLECTION_NAME}.")


if __name__ == "__main__":
    main()
