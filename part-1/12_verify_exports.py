
import os
import csv
import json

BASE = r"D:\ProjetBigData"
EXPORT_DIR = os.path.join(BASE, "reports", "aggregations")
AUDIT_FILE = os.path.join(BASE, "reports", "audit_mongodb.json")

print("=" * 60)
print("VERIFICATION DES EXPORTS DE LA PARTIE A")
print("=" * 60)

total_rows = 0
files_found = 0

for filename in sorted(os.listdir(EXPORT_DIR)):
    if filename.endswith(".csv"):
        path = os.path.join(EXPORT_DIR, filename)

        with open(path, "r", encoding="utf-8-sig", newline="") as f:
            reader = csv.reader(f)
            rows = list(reader)

        columns = len(rows[0]) if rows else 0
        data_rows = max(0, len(rows) - 1)

        print(f"\n{filename}")
        print(f"  Lignes de resultats : {data_rows}")
        print(f"  Colonnes : {columns}")

        total_rows += data_rows
        files_found += 1

print("\n" + "-" * 60)
print(f"Nombre de fichiers CSV : {files_found}")
print(f"Total des lignes exportees : {total_rows}")

print("\nVerification du rapport d'audit :")
if os.path.exists(AUDIT_FILE):
    with open(AUDIT_FILE, "r", encoding="utf-8") as f:
        json.load(f)
    print("audit_mongodb.json : PRESENT et JSON valide")
else:
    print("audit_mongodb.json : INTROUVABLE")

print("\nVERIFICATION TERMINEE")
print("=" * 60)
