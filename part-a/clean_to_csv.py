import csv
import hashlib
import re
from pathlib import Path

RAW_DIR = Path(r"C:\ProjetBigData\data_raw")
CLEAN_DIR = Path(r"C:\ProjetBigData\data_clean")

DEFAULT_FIELDS = [
    "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
    "proto", "service", "duration", "orig_bytes", "resp_bytes",
    "conn_state", "local_orig", "local_resp", "missed_bytes", "history",
    "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes",
    "tunnel_parents", "label", "detailed-label"
]

INT_FIELDS = {
    "id.orig_p", "id.resp_p", "orig_bytes", "resp_bytes",
    "missed_bytes", "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes"
}

FLOAT_FIELDS = {"ts", "duration"}


def clean_val(col: str, val):
    if val is None:
        return None
    s = str(val).strip()
    if s in ("", "-", "(empty)"):
        return None
    if col in INT_FIELDS:
        try:
            return int(s)
        except ValueError:
            return s
    if col in FLOAT_FIELDS:
        try:
            return float(s)
        except ValueError:
            return s
    if col == "label" and s.lower() == "benign":
        return "Benign"
    return s


def make_hash(scenario: str, source_file: str, row_dict: dict) -> str:
    payload = f"{scenario}|{source_file}|" + "|".join(
        "" if row_dict.get(k) is None else str(row_dict.get(k))
        for k in sorted(row_dict.keys())
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def process_file(file_path: Path):
    scenario = file_path.stem.replace(".conn.log", "").strip()
    source_file = file_path.name
    fields = DEFAULT_FIELDS[:]
    seen_hashes = set()
    cleaned_rows = []
    raw_count = 0
    dup_count = 0

    with file_path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\r\n")
            if not line or line.endswith(".crdownload"):
                continue

            if line.startswith("#"):
                if line.startswith("#fields"):
                    parts = re.split(r"\s+", line.strip())[1:]
                    if parts:
                        fields = ["detailed-label" if p == "det_label" else p for p in parts]
                continue

            raw_count += 1
            parts = re.split(r"\t+|\s{2,}", line.strip())
            if len(parts) < len(fields):
                parts = line.strip().split()

            if len(parts) < len(fields):
                parts.extend([None] * (len(fields) - len(parts)))
            elif len(parts) > len(fields):
                tail = " ".join(str(x) for x in parts[len(fields) - 1 :] if x is not None)
                parts = parts[: len(fields) - 1] + [tail]

            row = {}
            for col, raw_v in zip(fields, parts):
                out_col = "detailed-label" if col == "det_label" else col
                row[out_col] = clean_val(out_col, raw_v)

            if "label" not in row:
                row["label"] = None
            if "detailed-label" not in row:
                row["detailed-label"] = None

            # Si label et detailed-label sont collés du style "Malicious   PartOfAHorizontalPortScan"
            if isinstance(row.get("label"), str) and " " in row["label"].strip() and row.get("detailed-label") is None:
                split_lbl = row["label"].strip().split(None, 1)
                row["label"] = split_lbl[0]
                row["detailed-label"] = split_lbl[1]

            row["scenario"] = scenario
            row["source_file"] = source_file
            doc_hash = make_hash(scenario, source_file, row)
            row["doc_hash"] = doc_hash

            if doc_hash in seen_hashes:
                dup_count += 1
                continue

            seen_hashes.add(doc_hash)
            cleaned_rows.append(row)

    CLEAN_DIR.mkdir(parents=True, exist_ok=True)
    out_csv = CLEAN_DIR / f"{scenario}.csv"

    output_cols = list(dict.fromkeys(
        ["detailed-label" if c == "det_label" else c for c in fields]
        + ["label", "detailed-label", "scenario", "source_file", "doc_hash"]
    ))

    with out_csv.open("w", newline="", encoding="utf-8") as out_f:
        writer = csv.DictWriter(out_f, fieldnames=output_cols)
        writer.writeheader()
        for r in cleaned_rows:
            writer.writerow({k: ("" if r.get(k) is None else r.get(k)) for k in output_cols})

    print(f"[OK] {source_file} -> {out_csv.name} | brutes={raw_count}, doublons={dup_count}, propres={len(cleaned_rows)}")


def main():
    files = [
        p for p in sorted(RAW_DIR.iterdir())
        if p.is_file() and not p.name.endswith(".crdownload") and not p.name.startswith(".")
    ]
    for p in files:
        process_file(p)


if __name__ == "__main__":
    main()
