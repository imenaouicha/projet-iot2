"""Requêtes Cypher d'analyse du graphe de communication, avec mesure du temps, diagnostic et isolation des erreurs.

Chaque requête retourne un statut : ok (>= 1 ligne), empty (0 ligne, avec explication chiffrée) ou error
(ex. timeout). Un échec n'interrompt pas les autres requêtes.
"""
import argparse
import json
import math
import statistics
import time

from neo4j import GraphDatabase, Query

from common import NEO4J_PASSWORD, NEO4J_URI, NEO4J_USER

QUERY_TIMEOUT_S = 120

QUERIES = {
    "top_hotes_degre": (
        "Top hôtes par degré (voisins distincts sortants + entrants)",
        """MATCH (h:Host)
           OPTIONAL MATCH (h)-[:COMMUNICATES_WITH]->(d:Host)
           WITH h, count(DISTINCT d) AS out_deg
           OPTIONAL MATCH (s:Host)-[:COMMUNICATES_WITH]->(h)
           WITH h, out_deg, count(DISTINCT s) AS in_deg
           RETURN h.ip AS ip, out_deg, in_deg, out_deg + in_deg AS degre
           ORDER BY degre DESC LIMIT $k""",
    ),
    "fan_out": (
        "Hôtes qui contactent beaucoup de destinations différentes (scan / propagation)",
        """MATCH (h:Host)-[c:COMMUNICATES_WITH]->(d:Host)
           WITH h, count(DISTINCT d) AS nb_dest, sum(c.flows) AS flux,
                sum(coalesce(c.malicious_flows, 0)) AS flux_mal
           WHERE nb_dest >= $min_dest
           RETURN h.ip AS ip, nb_dest, flux, flux_mal, round(100.0 * flux_mal / flux, 1) AS pct_malveillant
           ORDER BY nb_dest DESC LIMIT $k""",
    ),
    "fan_in": (
        "Hôtes contactés par beaucoup de sources (serveur C&C probable)",
        """MATCH (s:Host)-[c:COMMUNICATES_WITH]->(h:Host)
           WITH h, count(DISTINCT s) AS nb_src, sum(c.flows) AS flux,
                sum(coalesce(c.malicious_flows, 0)) AS flux_mal
           RETURN h.ip AS ip, nb_src, flux, flux_mal ORDER BY nb_src DESC LIMIT $k""",
    ),
    "ports_malveillants": (
        "Ports de destination les plus utilisés par les communications malveillantes",
        """MATCH ()-[c:COMMUNICATES_WITH]->()
           WHERE c.malicious_flows > 0
           RETURN c.port AS port, c.proto AS proto, sum(c.malicious_flows) AS flux_mal,
                  count(*) AS nb_relations
           ORDER BY flux_mal DESC LIMIT $k""",
    ),
    "chemin_court": (
        "Plus court chemin entre deux hôtes distincts (destination = hôte atteignable à fort fan-in)",
        """MATCH (a:Host {ip: $src}), (b:Host {ip: $dst})
           MATCH p = shortestPath((a)-[:COMMUNICATES_WITH*..5]->(b))
           RETURN [n IN nodes(p) | n.ip] AS chemin, length(p) AS longueur""",
    ),
    "voisins_2sauts": (
        "Hôtes distincts atteignables en 1 ou 2 sauts depuis un hôte source",
        """MATCH (a:Host {ip: $src})-[:COMMUNICATES_WITH]->(m:Host)
           WITH a, collect(DISTINCT m) AS h1
           UNWIND h1 AS m
           OPTIONAL MATCH (m)-[:COMMUNICATES_WITH]->(b:Host)
           WITH a, h1, collect(DISTINCT b) AS h2
           UNWIND (h1 + h2) AS x
           WITH a, x WHERE x <> a
           RETURN count(DISTINCT x) AS nb_hotes_atteints""",
    ),
}

Q_DIAG = """MATCH ()-[c:COMMUNICATES_WITH]->()
RETURN count(c) AS relations, sum(c.flows) AS flows, sum(coalesce(c.malicious_flows, 0)) AS mal_flows,
       sum(CASE WHEN c.malicious_flows > 0 THEN 1 ELSE 0 END) AS rels_with_mal,
       count(c.malicious_flows) AS rels_with_mal_property"""
Q_LABELS = "MATCH ()-[c:COMMUNICATES_WITH]->() RETURN c.label AS label, sum(c.flows) AS flows ORDER BY flows DESC"
Q_OUTDEG = """MATCH (h:Host)-[:COMMUNICATES_WITH]->(d:Host)
WITH h, count(DISTINCT d) AS n
RETURN count(h) AS hosts_with_out, max(n) AS max_out, percentileCont(n, 0.95) AS p95, percentileCont(n, 0.5) AS p50"""


def diagnose(session) -> dict:
    """Chiffres qui expliquent un résultat vide : propriétés présentes, flux malveillants, distribution du fan-out."""
    d = dict(session.run(Q_DIAG).single())
    d["labels"] = {r["label"]: r["flows"] for r in session.run(Q_LABELS)}
    o = session.run(Q_OUTDEG).single()
    d.update({"hosts_with_out": o["hosts_with_out"], "max_out_degree": o["max_out"],
              "p95_out_degree": o["p95"], "median_out_degree": o["p50"]})
    return d


def pick_endpoints(session):
    """src = hôte au plus grand fan-out ; dst = hôte atteignable (distinct de src) au plus fort fan-in,
    de préférence à 2 sauts (non adjacent) pour que le chemin soit non trivial."""
    row = session.run("""MATCH (h:Host)-[:COMMUNICATES_WITH]->(d:Host)
                         WITH h, count(DISTINCT d) AS n RETURN h.ip AS ip ORDER BY n DESC LIMIT 1""").single()
    if row is None:
        return None, None
    src = row["ip"]
    for cypher in (
        """MATCH (a:Host {ip: $src})-[:COMMUNICATES_WITH]->(:Host)-[:COMMUNICATES_WITH]->(b:Host)
           WHERE b <> a AND NOT (a)-[:COMMUNICATES_WITH]->(b)
           WITH DISTINCT b RETURN b.ip AS ip, COUNT { (:Host)-[:COMMUNICATES_WITH]->(b) } AS indeg
           ORDER BY indeg DESC LIMIT 1""",
        """MATCH (a:Host {ip: $src})-[:COMMUNICATES_WITH]->(b:Host) WHERE b <> a
           WITH DISTINCT b RETURN b.ip AS ip, COUNT { (:Host)-[:COMMUNICATES_WITH]->(b) } AS indeg
           ORDER BY indeg DESC LIMIT 1"""):
        r = session.run(cypher, src=src).single()
        if r is not None:
            return src, r["ip"]
    return src, None


def _explain_empty(name, params, diag):
    if diag["relations"] == 0:
        return "graphe vide : aucune relation COMMUNICATES_WITH (import non fait ou --reset sans réimport)"
    if name == "ports_malveillants":
        if diag["rels_with_mal_property"] == 0:
            return "propriété malicious_flows absente des relations : réimporter avec le neo4j_import.py corrigé"
        if diag["mal_flows"] == 0:
            return (f"aucun flux Malicious dans le graphe (labels présents : {diag['labels']}) : "
                    f"vérifier la normalisation des labels dans common.py / les valeurs de la collection Mongo")
        return "aucune relation avec malicious_flows > 0 malgré des flux malveillants : incohérence à investiguer"
    if name == "fan_out":
        return (f"aucun hôte avec >= {params['min_dest']} destinations distinctes "
                f"(max observé = {diag['max_out_degree']}, p95 = {diag['p95_out_degree']})")
    if name == "chemin_court":
        return "pas de chemin <= 5 sauts entre les deux hôtes choisis (ou aucun hôte destination atteignable)"
    return "0 ligne retournée"


def run_query(session, name, params, repeat=5, diag=None) -> dict:
    """Exécute une requête `repeat` fois (médiane) ; ne lève jamais d'exception."""
    title, cypher = QUERIES[name]
    res = {"title": title, "status": "ok", "median_s": None, "mean_s": None, "n_rows": 0, "note": "",
           "error": None, "sample": []}
    p = dict(params)
    try:
        if name in ("chemin_court", "voisins_2sauts") and not p.get("src"):
            res.update(status="empty", note="graphe vide : pas d'hôte source")
            return res
        if name == "chemin_court" and not p.get("dst"):
            res.update(status="empty", note="aucune destination atteignable depuis la source")
            return res

        def execute(prm):
            times, rows = [], []
            for _ in range(repeat):
                t0 = time.perf_counter()
                rows = [r.data() for r in session.run(Query(cypher, timeout=QUERY_TIMEOUT_S), **prm)]
                times.append(time.perf_counter() - t0)
            return rows, times

        rows, times = execute(p)
        if not rows and name == "fan_out" and diag and (diag.get("max_out_degree") or 0) >= 2:
            # seuil demandé trop haut pour ce jeu de données : repli explicite sur le p95 du fan-out observé
            alt = max(2, min(int(math.ceil(diag["p95_out_degree"])), int(diag["max_out_degree"])))
            res["note"] = (f"0 ligne au seuil demandé {p['min_dest']} (max observé {diag['max_out_degree']}) ; "
                           f"seuil abaissé à {alt} (p95 du fan-out)")
            p["min_dest"] = alt
            rows, times = execute(p)
        res.update(median_s=statistics.median(times), mean_s=statistics.mean(times), n_rows=len(rows),
                   sample=rows[:3], params_used={k: v for k, v in p.items() if k in ("min_dest", "src", "dst", "k")})
        if not rows:
            res["status"] = "empty"
            res["note"] = (res["note"] + " | " if res["note"] else "") + _explain_empty(name, p, diag or {
                "relations": 1, "labels": {}, "max_out_degree": None, "p95_out_degree": None,
                "rels_with_mal_property": 1, "mal_flows": 1})
    except Exception as e:  # noqa: BLE001  (timeout, erreur Cypher, connexion...)
        res.update(status="error", error=f"{type(e).__name__}: {e}")
    return res


def run_all(repeat=5, k=10, min_dest=20, verbose=True, driver=None) -> dict:
    """{'diagnostics': {...}, 'queries': {nom: résultat}}. Chaque requête est isolée."""
    own = driver is None
    driver = driver or GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
    out = {"diagnostics": None, "queries": {}}
    try:
        with driver.session() as s:
            diag = out["diagnostics"] = diagnose(s)
            src, dst = pick_endpoints(s)
            params = {"k": k, "min_dest": min_dest, "src": src, "dst": dst}
            for name in QUERIES:
                out["queries"][name] = r = run_query(s, name, params, repeat, diag)
                if verbose:
                    med = f"{r['median_s'] * 1000:.1f} ms" if r["median_s"] is not None else "-"
                    print(f"\n== {r['title']}\n   statut {r['status']}, médiane {med} ({repeat} exécutions), "
                          f"{r['n_rows']} ligne(s) {r['note'] or ''} {r['error'] or ''}")
                    for row in r["sample"]:
                        print("  ", row)
    finally:
        if own:
            driver.close()
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--repeat", type=int, default=5)
    ap.add_argument("--k", type=int, default=10)
    ap.add_argument("--min-dest", type=int, default=20)
    a = ap.parse_args()
    res = run_all(a.repeat, a.k, a.min_dest)
    print("\nDiagnostics :", json.dumps(res["diagnostics"], indent=2, default=str))
