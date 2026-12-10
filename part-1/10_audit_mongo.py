
from pymongo import MongoClient
from pathlib import Path
import json

client = MongoClient("mongodb://localhost:27017/")
db = client["iot23_bigdata"]
collection = db["conn_flows_partie_a"]

REPORT_DIR = Path(r"D:\ProjetBigData\reports")
REPORT_DIR.mkdir(parents=True, exist_ok=True)

print("=" * 65)
print("AUDIT DE LA COLLECTION MONGODB")
print("=" * 65)

# 1. Nombre total de documents
total = collection.count_documents({})
print("\n1. TOTAL DOCUMENTS :", f"{total:,}")

# 2. Repartition par etiquette
print("\n2. REPARTITION PAR LABEL")

for item in collection.aggregate([
    {"$group": {"_id": "$label", "total": {"$sum": 1}}},
    {"$sort": {"_id": 1}}
]):
    print(item["_id"], ":", f"{item['total']:,}")

# 3. Repartition par scenario
print("\n3. REPARTITION PAR SCENARIO")

scenario_results = list(collection.aggregate([
    {
        "$group": {
            "_id": "$scenario",
            "total": {"$sum": 1}
        }
    },
    {"$sort": {"_id": 1}}
]))

for item in scenario_results:
    print(item["_id"], ":", f"{item['total']:,}")

# 4. Verification des champs
print("\n4. VERIFICATION DES CHAMPS")

sample = collection.find_one()

if sample:
    fields = sorted(sample.keys())
    print("Nombre de champs :", len(fields))
    for field in fields:
        print("-", field)

# 5. Valeurs manquantes
print("\n5. VALEURS MANQUANTES")

fields_to_check = [
    "ts", "uid", "id_orig_h", "id_orig_p",
    "id_resp_h", "id_resp_p", "proto",
    "label", "detailed_label", "scenario",
    "source_file", "doc_hash"
]

missing_report = {}

for field in fields_to_check:
    count = collection.count_documents({
        "$or": [
            {field: None},
            {field: {"$exists": False}},
            {field: ""}
        ]
    })

    missing_report[field] = count
    print(field, ":", f"{count:,}")

# 6. Doublons doc_hash
print("\n6. VERIFICATION DOC_HASH")

missing_hash = collection.count_documents({
    "$or": [
        {"doc_hash": None},
        {"doc_hash": {"$exists": False}},
        {"doc_hash": ""}
    ]
})

unique_hash_index = collection.index_information()

print("Doc_hash manquants :", f"{missing_hash:,}")
print("Index disponibles :")

for name, details in unique_hash_index.items():
    print(name, ":", details["key"],
          "| Unique :", details.get("unique", False))

# 7. Statistiques MongoDB
print("\n7. STATISTIQUES DE LA COLLECTION")

stats = db.command("collStats", "conn_flows_partie_a")

print("Taille logique (MB) :",
      round(stats["size"] / 1024**2, 2))
print("Taille stockage (MB) :",
      round(stats["storageSize"] / 1024**2, 2))
print("Taille index (MB) :",
      round(stats["totalIndexSize"] / 1024**2, 2))

# 8. Rapport JSON
report = {
    "total_documents": total,
    "labels": list(collection.aggregate([
        {"$group": {"_id": "$label", "total": {"$sum": 1}}}
    ])),
    "scenarios": scenario_results,
    "missing_fields": missing_report,
    "missing_doc_hash": missing_hash,
    "collection_stats_mb": {
        "logical": round(stats["size"] / 1024**2, 2),
        "storage": round(stats["storageSize"] / 1024**2, 2),
        "indexes": round(stats["totalIndexSize"] / 1024**2, 2)
    }
}

report_path = REPORT_DIR / "audit_mongodb.json"

with open(report_path, "w", encoding="utf-8") as f:
    json.dump(report, f, indent=4, ensure_ascii=False)

print("\nRapport sauvegarde :", report_path)
print("\nAUDIT TERMINE.")

client.close()
