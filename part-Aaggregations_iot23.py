import os
from pprint import pprint
from pymongo import MongoClient

MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017/")
DB_NAME = "iot23_bigdata"
COLLECTION_NAME = "conn_flows"
OUTPUT_FILE = r"C:\ProjetBigData\resultats_agregations.txt"


def run_aggregations():
    client = MongoClient(MONGO_URI)
    col = client[DB_NAME][COLLECTION_NAME]

    queries = {
        "Q1_flux_par_label": [
            {"$group": {"_id": "$label", "total_flux": {"$sum": 1}}},
            {"$sort": {"total_flux": -1}},
        ],
        "Q2_flux_par_detailed_label": [
            {"$group": {"_id": "$detailed_label", "total_flux": {"$sum": 1}}},
            {"$sort": {"total_flux": -1}},
        ],
        "Q3_flux_et_octets_par_scenario": [
            {
                "$group": {
                    "_id": "$scenario",
                    "total_flux": {"$sum": 1},
                    "total_orig_bytes": {"$sum": {"$ifNull": ["$orig_bytes", 0]}},
                    "total_resp_bytes": {"$sum": {"$ifNull": ["$resp_bytes", 0]}},
                }
            },
            {"$sort": {"total_flux": -1}},
        ],
        "Q4_flux_par_protocole": [
            {"$group": {"_id": "$proto", "total_flux": {"$sum": 1}}},
            {"$sort": {"total_flux": -1}},
        ],
        "Q5_top10_ip_sources": [
            {"$group": {"_id": "$id_orig_h", "total_flux": {"$sum": 1}}},
            {"$sort": {"total_flux": -1}},
            {"$limit": 10},
        ],
        "Q6_top10_ports_destinations": [
            {"$group": {"_id": "$id_resp_p", "total_flux": {"$sum": 1}}},
            {"$sort": {"total_flux": -1}},
            {"$limit": 10},
        ],
        "Q7_etats_connexion": [
            {"$group": {"_id": "$conn_state", "total_flux": {"$sum": 1}}},
            {"$sort": {"total_flux": -1}},
        ],
        "Q8_moyennes_par_label": [
            {
                "$group": {
                    "_id": "$label",
                    "total_flux": {"$sum": 1},
                    "duree_moyenne": {"$avg": "$duration"},
                    "orig_bytes_moyen": {"$avg": "$orig_bytes"},
                    "resp_bytes_moyen": {"$avg": "$resp_bytes"},
                }
            },
            {"$sort": {"total_flux": -1}},
        ],
    }

    lines = []
    for name, pipeline in queries.items():
        results = list(col.aggregate(pipeline, allowDiskUse=True))
        header = f"=== {name} ==="
        print(header)
        lines.append(header)
        for item in results:
            print(" ", item)
            lines.append(f"  {item}")
        lines.append("")

    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    print(f"[OK] Résultats enregistrés dans {OUTPUT_FILE}")


if __name__ == "__main__":
    run_aggregations()
