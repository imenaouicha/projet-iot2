import csv
from collections import Counter
from pathlib import Path

CLEAN_DIR = Path(r"C:\ProjetBigData\data_clean")
REPORT_FILE = Path(r"C:\ProjetBigData\rapport_qualite.md")


def main():
    csv_files = sorted(CLEAN_DIR.glob("*.csv"))
    if not csv_files:
        print("Aucun fichier CSV trouvé dans", CLEAN_DIR)
        return

    total_rows = 0
    rows_per_scenario = {}
    missing_counts = Counter()
    label_counts = Counter()
    detailed_label_counts = Counter()
    columns = []

    for csv_path in csv_files:
        scenario_rows = 0
        with csv_path.open("r", encoding="utf-8", errors="replace") as f:
            reader = csv.DictReader(f)
            if not columns and reader.fieldnames:
                columns = list(reader.fieldnames)
            for row in reader:
                total_rows += 1
                scenario_rows += 1

                for col, val in row.items():
                    if val is None or str(val).strip() == "":
                        missing_counts[col] += 1

                lbl = (row.get("label") or "(vide)").strip()
                if lbl == "":
                    lbl = "(vide)"
                label_counts[lbl] += 1

                dlbl = (row.get("detailed-label") or "(vide)").strip()
                if dlbl == "":
                    dlbl = "(vide)"
                detailed_label_counts[dlbl] += 1

        rows_per_scenario[csv_path.stem] = scenario_rows

    lines = []
    lines.append("# Rapport de Qualité des Données — IoT-23 (Étudiant A)\n")
    lines.append(f"- **Nombre de scénarios traités :** {len(csv_files)}\n")
    lines.append(f"- **Nombre total de lignes nettoyées :** {total_rows}\n\n")

    lines.append("## 1. Volume par scénario\n")
    lines.append("| Scénario | Nombre de lignes | Part (%) |\n")
    lines.append("|---|---:|---:|\n")
    for sc, cnt in sorted(rows_per_scenario.items(), key=lambda x: x[1], reverse=True):
        pct = (cnt / total_rows * 100) if total_rows else 0
        lines.append(f"| {sc} | {cnt} | {pct:.2f}% |\n")

    lines.append("\n## 2. Répartition des classes (`label`) et déséquilibre\n")
    lines.append("| Label | Nombre de lignes | Part (%) |\n")
    lines.append("|---|---:|---:|\n")
    for lbl, cnt in label_counts.most_common():
        pct = (cnt / total_rows * 100) if total_rows else 0
        lines.append(f"| {lbl} | {cnt} | {pct:.2f}% |\n")

    non_benign = total_rows - label_counts.get("Benign", 0)
    benign = label_counts.get("Benign", 0)
    ratio = (non_benign / benign) if benign > 0 else float("inf")
    lines.append(f"\n- **Déséquilibre observé :** {non_benign} flux non-Benign contre {benign} flux Benign (ratio ~ {ratio:.2f}x).\n")

    lines.append("\n## 3. Répartition détaillée (`detailed-label`)\n")
    lines.append("| Detailed Label | Nombre de lignes | Part (%) |\n")
    lines.append("|---|---:|---:|\n")
    for dlbl, cnt in detailed_label_counts.most_common():
        pct = (cnt / total_rows * 100) if total_rows else 0
        lines.append(f"| {dlbl} | {cnt} | {pct:.2f}% |\n")

    lines.append("\n## 4. Taux de valeurs manquantes par colonne\n")
    lines.append("| Colonne | Valeurs manquantes | Taux manquants (%) |\n")
    lines.append("|---|---:|---:|\n")
    for col in columns:
        miss = missing_counts[col]
        pct = (miss / total_rows * 100) if total_rows else 0
        lines.append(f"| {col} | {miss} | {pct:.2f}% |\n")

    REPORT_FILE.write_text("".join(lines), encoding="utf-8")
    print(f"[OK] Rapport généré : {REPORT_FILE}")


if __name__ == "__main__":
    main()
