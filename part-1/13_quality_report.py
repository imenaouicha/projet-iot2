
import os
import csv
import gzip
import json
from datetime import datetime

BASE = r"D:\ProjetBigData"
DATA_DIR = os.path.join(BASE, "data_clean")
REPORT_DIR = os.path.join(BASE, "reports")

SCENARIOS = [
    "CTU-Honeypot-Capture-4-1",
    "CTU-Honeypot-Capture-7-1",
    "CTU-IoT-Malware-Capture-34-1",
    "CTU-IoT-Malware-Capture-48-1",
    "CTU-IoT-Malware-Capture-49-1",
]

CRITICAL_FIELDS = [
    "ts", "uid", "id.orig_h", "id.orig_p",
    "id.resp_h", "id.resp_p", "proto",
    "label", "scenario", "source_file", "doc_hash"
]

INTEGER_FIELDS = [
    "id.orig_p", "id.resp_p", "orig_bytes", "resp_bytes",
    "missed_bytes", "orig_pkts", "orig_ip_bytes",
    "resp_pkts", "resp_ip_bytes"
]

FLOAT_FIELDS = ["ts", "duration"]

os.makedirs(REPORT_DIR, exist_ok=True)

results = []
grand_total = 0
grand_benign = 0
grand_malicious = 0

print("=" * 65)
print("RAPPORT DE QUALITE - PARTIE A")
print("=" * 65)

for scenario in SCENARIOS:
    filename = scenario + ".csv.gz"
    path = os.path.join(DATA_DIR, filename)

    if not os.path.exists(path):
        print(f"\nFICHIER INTROUVABLE : {filename}")
        continue

    print(f"\nAnalyse : {filename}")

    total = 0
    benign = 0
    malicious = 0
    other_labels = 0
    missing_critical_rows = 0
    missing_critical_values = 0
    missing_detailed_label = 0
    invalid_numeric_values = 0

    with gzip.open(path, "rt", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)

        for row in reader:
            total += 1
            row_has_missing_critical = False

            for field in CRITICAL_FIELDS:
                value = row.get(field)
                if value is None or value.strip() in ("", "-", "(empty)"):
                    missing_critical_values += 1
                    row_has_missing_critical = True

            if row_has_missing_critical:
                missing_critical_rows += 1

            label = (row.get("label") or "").strip().lower()

            if label == "benign":
                benign += 1
            elif label == "malicious":
                malicious += 1
            else:
                other_labels += 1

            detailed = row.get("detailed-label")
            if detailed is None or detailed.strip() in ("", "-", "(empty)"):
                missing_detailed_label += 1

            for field in INTEGER_FIELDS:
                value = row.get(field)
                if value is not None and value.strip() not in ("", "-", "(empty)"):
                    try:
                        int(value)
                    except ValueError:
                        invalid_numeric_values += 1

            for field in FLOAT_FIELDS:
                value = row.get(field)
                if value is not None and value.strip() not in ("", "-", "(empty)"):
                    try:
                        float(value)
                    except ValueError:
                        invalid_numeric_values += 1

    result = {
        "scenario": scenario,
        "total_rows": total,
        "benign": benign,
        "malicious": malicious,
        "other_labels": other_labels,
        "rows_with_missing_critical_values": missing_critical_rows,
        "missing_critical_values": missing_critical_values,
        "missing_detailed_label": missing_detailed_label,
        "invalid_numeric_values": invalid_numeric_values
    }

    results.append(result)

    grand_total += total
    grand_benign += benign
    grand_malicious += malicious

    print(f"  Lignes : {total:,}")
    print(f"  Benign : {benign:,}")
    print(f"  Malicious : {malicious:,}")
    print(f"  Lignes avec champs critiques manquants : {missing_critical_rows:,}")
    print(f"  detailed-label manquant : {missing_detailed_label:,}")
    print(f"  Valeurs numeriques invalides : {invalid_numeric_values:,}")

csv_path = os.path.join(REPORT_DIR, "rapport_qualite_partie_a.csv")
json_path = os.path.join(REPORT_DIR, "rapport_qualite_partie_a.json")

if results:
    with open(csv_path, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(results[0].keys()))
        writer.writeheader()
        writer.writerows(results)

    report = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "scenarios_analyses": len(results),
        "total_rows": grand_total,
        "total_benign": grand_benign,
        "total_malicious": grand_malicious,
        "details": results
    }

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=4)

    print("\n" + "=" * 65)
    print("RAPPORT DE QUALITE GENERE")
    print(f"Scenarios analyses : {len(results)}")
    print(f"Total des lignes : {grand_total:,}")
    print(f"Benign : {grand_benign:,}")
    print(f"Malicious : {grand_malicious:,}")
    print(f"CSV : {csv_path}")
    print(f"JSON : {json_path}")
    print("=" * 65)
else:
    print("\nAucun fichier n'a pu etre analyse.")
