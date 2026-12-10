
from pymongo import MongoClient
from pathlib import Path
import csv

# Connexion MongoDB
client = MongoClient("mongodb://localhost:27017/")
collection = client["iot23_bigdata"]["conn_flows_partie_a"]

# Dossier de sortie
OUTPUT_DIR = Path(r"D:\ProjetBigData\reports\aggregations")
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def export_csv(filename, pipeline):
    print(f"\nExecution : {filename}")

    results = list(collection.aggregate(
        pipeline,
        allowDiskUse=True
    ))

    if not results:
        print("Aucun resultat.")
        return

    output_path = OUTPUT_DIR / filename

    # Aplatir les resultats MongoDB en CSV
    columns = set()
    for row in results:
        columns.update(row.keys())

    columns = sorted(columns)

    with open(output_path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=columns)
        writer.writeheader()

        for row in results:
            writer.writerow(row)

    print("Nombre de resultats :", len(results))
    print("Fichier :", output_path)


# 1. Repartition globale par label
export_csv(
    "01_repartition_labels.csv",
    [
        {
            "$group": {
                "_id": "$label",
                "total": {"$sum": 1}
            }
        },
        {"$sort": {"_id": 1}}
    ]
)


# 2. Nombre de connexions par scenario
export_csv(
    "02_connexions_scenarios.csv",
    [
        {
            "$group": {
                "_id": "$scenario",
                "total": {"$sum": 1}
            }
        },
        {"$sort": {"total": -1}}
    ]
)


# 3. Labels par scenario
export_csv(
    "03_labels_par_scenario.csv",
    [
        {
            "$group": {
                "_id": {
                    "scenario": "$scenario",
                    "label": "$label"
                },
                "total": {"$sum": 1}
            }
        },
        {"$sort": {"_id.scenario": 1, "_id.label": 1}}
    ]
)


# 4. Repartition par protocole
export_csv(
    "04_protocoles.csv",
    [
        {
            "$group": {
                "_id": "$proto",
                "total": {"$sum": 1}
            }
        },
        {"$sort": {"total": -1}}
    ]
)


# 5. Top 10 des IP sources
export_csv(
    "05_top_ip_sources.csv",
    [
        {
            "$group": {
                "_id": "$id_orig_h",
                "total": {"$sum": 1}
            }
        },
        {"$sort": {"total": -1}},
        {"$limit": 10}
    ]
)


# 6. Top 10 des IP destinations
export_csv(
    "06_top_ip_destinations.csv",
    [
        {
            "$group": {
                "_id": "$id_resp_h",
                "total": {"$sum": 1}
            }
        },
        {"$sort": {"total": -1}},
        {"$limit": 10}
    ]
)


# 7. Repartition par etat de connexion
export_csv(
    "07_etats_connexion.csv",
    [
        {
            "$group": {
                "_id": "$conn_state",
                "total": {"$sum": 1}
            }
        },
        {"$sort": {"total": -1}}
    ]
)


print("\n" + "=" * 60)
print("LES 7 AGREGATIONS SONT TERMINEES.")
print("Dossier :", OUTPUT_DIR)
print("=" * 60)

client.close()
