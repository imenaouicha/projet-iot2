# Résultats du Benchmark (Comparaisons Équivalentes)

Comparaison des temps médians sur 3 exécutions (8 millions de lignes).

| Base    | Operation         |   Median_s |   Result |
|:--------|:------------------|-----------:|---------:|
| MongoDB | Count Flows       |  0.006492  |   8828626|
| Neo4j   | Count Flows (sum) | 12.3557    |  8828626 |
| Redis   | Count Flows (sum) |  0.0658353 |  8828626 |
| MongoDB | Top 10 Src IPs    |  0.0029193 |       10 |
| Neo4j   | Top 10 Src IPs    | 19.4219    |       10 |
| Redis   | Top 10 Src IPs    |  0.0861275 |       10 |
