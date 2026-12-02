# Rapport de Qualité des Données — IoT-23 (Étudiant A)
- **Nombre de scénarios traités :** 7
- **Nombre total de lignes nettoyées :** 1203434

## 1. Volume par scénario
| Scénario | Nombre de lignes | Part (%) |
|---|---:|---:|
| Hide and Seek | 1008748 | 83.82% |
| Muhstik | 156103 | 12.97% |
| Mirai | 23145 | 1.92% |
| Hakai | 10403 | 0.86% |
| Torii | 3209 | 0.27% |
| Amazon Echo Dot | 1374 | 0.11% |
| Philips hue Bridge | 452 | 0.04% |

## 2. Répartition des classes (`label`) et déséquilibre
| Label | Nombre de lignes | Part (%) |
|---|---:|---:|
| Malicious | 720500 | 59.87% |
| Benign | 482934 | 40.13% |

- **Déséquilibre observé :** 720500 flux non-Benign contre 482934 flux Benign (ratio ~ 1.49x).

## 3. Répartition détaillée (`detailed-label`)
| Detailed Label | Nombre de lignes | Part (%) |
|---|---:|---:|
| PartOfAHorizontalPortScan | 685184 | 56.94% |
| (vide) | 482934 | 40.13% |
| C&C | 14944 | 1.24% |
| DDoS | 14394 | 1.20% |
| Attack | 5962 | 0.50% |
| C&C-Torii | 16 | 0.00% |

## 4. Taux de valeurs manquantes par colonne
| Colonne | Valeurs manquantes | Taux manquants (%) |
|---|---:|---:|
| ts | 0 | 0.00% |
| uid | 0 | 0.00% |
| id.orig_h | 0 | 0.00% |
| id.orig_p | 0 | 0.00% |
| id.resp_h | 0 | 0.00% |
| id.resp_p | 0 | 0.00% |
| proto | 0 | 0.00% |
| service | 1190679 | 98.94% |
| duration | 895437 | 74.41% |
| orig_bytes | 895437 | 74.41% |
| resp_bytes | 895437 | 74.41% |
| conn_state | 0 | 0.00% |
| local_orig | 1203434 | 100.00% |
| local_resp | 1203434 | 100.00% |
| missed_bytes | 0 | 0.00% |
| history | 18714 | 1.56% |
| orig_pkts | 0 | 0.00% |
| orig_ip_bytes | 0 | 0.00% |
| resp_pkts | 0 | 0.00% |
| resp_ip_bytes | 0 | 0.00% |
| tunnel_parents | 1203434 | 100.00% |
| label | 0 | 0.00% |
| detailed-label | 482934 | 40.13% |
| scenario | 0 | 0.00% |
| source_file | 0 | 0.00% |
| doc_hash | 0 | 0.00% |
