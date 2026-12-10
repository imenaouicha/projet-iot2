# Résultats du Benchmark

Comparaison des temps d'exécution sur les 8 millions de lignes.

| Base    | Operation                  |    Time_s |    Rows |
|:--------|:---------------------------|----------:|--------:|
| MongoDB | Estimated Count            | 0.0227169 | 8828626 |
| Neo4j   | Count Hosts                | 0.0710112 | 6679218 |
| Redis   | Top 10 Src IPs (ZREVRANGE) | 0.0334972 |       1 |
