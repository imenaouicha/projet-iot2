# Modélisation MongoDB — IoT-23 (Étudiant A)

## 1. Base et collection
- **Base de données :** `iot23_bigdata`
- **Collection :** `conn_flows`
- **Volume :** 1 203 434 documents (chargés par lots de 10 000 avec `insert_many(..., ordered=False)`)

## 2. Structure d'un document
Chaque document représente un flux réseau nettoyé issu d'un fichier `.labeled` de Zeek :

- **Identification et réseau :** `ts` (float), `uid` (str), `id_orig_h` (str), `id_orig_p` (int), `id_resp_h` (str), `id_resp_p` (int), `proto` (str), `service` (str | null)
- **Métriques du flux :** `duration` (float | null), `orig_bytes` (int | null), `resp_bytes` (int | null), `conn_state` (str | null), `local_orig` (str | null), `local_resp` (str | null), `missed_bytes` (int | null), `history` (str | null), `orig_pkts` (int | null), `orig_ip_bytes` (int | null), `resp_pkts` (int | null), `resp_ip_bytes` (int | null), `tunnel_parents` (str | null)
- **Labels :** `label` (`Benign` / `Malicious`), `detailed_label` (`PartOfAHorizontalPortScan`, `C&C`, `DDoS`, `Attack`, `C&C-Torii`, ou `null`)
- **Provenance :** `scenario` (str), `source_file` (str), `doc_hash` (str SHA-256 unique)

## 3. Index créés
- `doc_hash` (index unique pour garantir l'unicité et la traçabilité)
- `label`
- `detailed_label`
- `scenario`
- `source_file`
- `proto`
- `id_orig_h`
