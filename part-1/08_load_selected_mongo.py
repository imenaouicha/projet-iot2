
import csv
import gzip
from pathlib import Path

from pymongo import MongoClient
from pymongo.errors import BulkWriteError

# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

CLEAN_DIR = Path(r"D:\ProjetBigData\data_clean")

SCENARIOS = [
    "CTU-Honeypot-Capture-4-1",
    "CTU-Honeypot-Capture-7-1",
    "CTU-IoT-Malware-Capture-34-1",
    "CTU-IoT-Malware-Capture-48-1",
    "CTU-IoT-Malware-Capture-49-1",
]

MONGO_URI = "mongodb://localhost:27017/"
DB_NAME = "iot23_bigdata"
COLLECTION_NAME = "conn_flows_partie_a"

BATCH_SIZE = 5000

INTEGER_FIELDS = {
    "id_orig_p", "id_resp_p",
    "orig_bytes", "resp_bytes",
    "missed_bytes", "orig_pkts",
    "orig_ip_bytes", "resp_pkts",
    "resp_ip_bytes",
}

FLOAT_FIELDS = {"ts", "duration"}


# --------------------------------------------------
# CONVERSION DES DONNEES
# --------------------------------------------------

def convert_value(key, value):
    value = value.strip()

    if value in ("", "-", "(empty)"):
        return None

    if key in INTEGER_FIELDS:
        try:
            return int(value)
        except ValueError:
            return None

    if key in FLOAT_FIELDS:
        try:
            return float(value)
        except ValueError:
            return None

    return value


def prepare_document(row):
    document = {}

    for original_key, value in row.items():
        key = original_key.replace(".", "_").replace("-", "_")
        document[key] = convert_value(key, value or "")

    if not document.get("doc_hash"):
        raise ValueError("Document sans doc_hash")

    return document


# --------------------------------------------------
# CONNEXION MONGODB
# --------------------------------------------------

client = MongoClient(MONGO_URI)
client.admin.command("ping")

db = client[DB_NAME]
collection = db[COLLECTION_NAME]

# Index unique pour eviter les doublons.
collection.create_index("doc_hash", unique=True)

print("Connexion MongoDB reussie.")
print("Collection :", COLLECTION_NAME)
print("=" * 65)


# --------------------------------------------------
# IMPORTATION PAR LOTS
# --------------------------------------------------

total_inserted = 0
total_duplicates = 0

for scenario in SCENARIOS:

    path = CLEAN_DIR / f"{scenario}.csv.gz"

    if not path.exists():
        raise FileNotFoundError(f"Fichier absent : {path}")

    print(f"\nImportation : {scenario}")

    batch = []
    file_inserted = 0
    file_duplicates = 0
    file_read = 0

    with gzip.open(path, "rt", encoding="utf-8", newline="") as f:

        reader = csv.DictReader(f)

        for row in reader:
            document = prepare_document(row)
            batch.append(document)
            file_read += 1

            if len(batch) >= BATCH_SIZE:
                try:
                    result = collection.insert_many(
                        batch,
                        ordered=False
                    )
                    inserted = len(result.inserted_ids)

                except BulkWriteError as error:
                    details = error.details
                    errors = details.get("writeErrors", [])

                    if any(e.get("code") != 11000 for e in errors):
                        raise

                    inserted = details.get("nInserted", 0)
                    duplicates = len(errors)
                    file_duplicates += duplicates

                file_inserted += inserted
                batch.clear()

                if file_read % 100000 == 0:
                    print(
                        f"  Lignes lues : {file_read:,} | "
                        f"Inserees : {file_inserted:,}"
                    )

        # Dernier lot du fichier
        if batch:
            try:
                result = collection.insert_many(
                    batch,
                    ordered=False
                )
                inserted = len(result.inserted_ids)

            except BulkWriteError as error:
                details = error.details
                errors = details.get("writeErrors", [])

                if any(e.get("code") != 11000 for e in errors):
                    raise

                inserted = details.get("nInserted", 0)
                duplicates = len(errors)
                file_duplicates += duplicates

            file_inserted += inserted
            batch.clear()

    total_inserted += file_inserted
    total_duplicates += file_duplicates

    print("Lignes lues :", f"{file_read:,}")
    print("Documents inseres :", f"{file_inserted:,}")
    print("Doublons ignores :", f"{file_duplicates:,}")


# --------------------------------------------------
# INDEX SUPPLEMENTAIRES
# --------------------------------------------------

print("\nCreation des index supplementaires...")

collection.create_index("label")
collection.create_index("scenario")
collection.create_index("detailed_label")
collection.create_index("proto")
collection.create_index("ts")

print("Index crees.")


# --------------------------------------------------
# BILAN FINAL
# --------------------------------------------------

print("\n" + "=" * 65)
print("BILAN DE L'IMPORTATION")
print("=" * 65)

print("Documents inseres pendant cette execution :",
      f"{total_inserted:,}")
print("Doublons ignores :", f"{total_duplicates:,}")
print("Total dans la collection :",
      f"{collection.count_documents({}):,}")

print("\nRepartition par etiquette :")

for result in collection.aggregate([
    {
        "$group": {
            "_id": "$label",
            "total": {"$sum": 1}
        }
    },
    {"$sort": {"_id": 1}}
]):
    print(result["_id"], ":", f"{result['total']:,}")

print("\nImportation terminee.")
client.close()
