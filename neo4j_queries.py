"""Requêtes Cypher d'analyse du graphe de communication, avec mesure du temps."""
import argparse
import statistics
import time

from neo4j import GraphDatabase

from common import NEO4J_PASSWORD, NEO4J_URI, NEO4J_USER

QUERIES = {
    "top_hotes_degre": (
        "Top hôtes par degré (entrant + sortant)",
        """MATCH (h:Host)
           OPTIONAL MATCH (h)-[o:COMMUNICATES_WITH]->(d:Host)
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
                sum(c.malicious_flows) AS flux_mal
           WHERE nb_dest >= $min_dest
           RETURN h.ip AS ip, nb_dest, flux, flux_mal, round(100.0*flux_mal/flux, 1) AS pct_malveillant
           ORDER BY nb_dest DESC LIMIT $k""",
    ),
    "fan_in": (
        "Hôtes contactés par beaucoup de sources (serveur C&C probable)",
        """MATCH (s:Host)-[c:COMMUNICATES_WITH]->(h:Host)
           WITH h, count(DISTINCT s) AS nb_src, sum(c.flows) AS flux, sum(c.malicious_flows) AS flux_mal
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
        "Plus court chemin entre deux hôtes (par défaut : plus gros fan-out -> plus gros fan-in)",
        """MATCH (a:Host {ip: $src}), (b:Host {ip: $dst})
           WHERE a.ip <> b.ip
           MATCH p = shortestPath((a)-[:COMMUNICATES_WITH*..5]->(b))
           RETURN [n IN nodes(p) | n.ip] AS chemin, length(p) AS longueur""",
    ),
    "voisins_2sauts": (
        "Hôtes atteignables en 2 sauts depuis un hôte source",
        """MATCH (a:Host {ip: $src})-[:COMMUNICATES_WITH*1..2]->(b:Host)
           WHERE a <> b
           RETURN count(DISTINCT b) AS nb_hotes_atteints""",
    ),
}


def pick_endpoints(session):
    src = session.run("""MATCH (h:Host)-[:COMMUNICATES_WITH]->(d:Host)
                         WITH h, count(DISTINCT d) AS n RETURN h.ip AS ip ORDER BY n DESC LIMIT 1""").single()["ip"]
    dst = session.run("""MATCH (s:Host)-[:COMMUNICATES_WITH]->(h:Host)
                         WITH h, count(DISTINCT s) AS n RETURN h.ip AS ip ORDER BY n DESC LIMIT 1""").single()["ip"]
    return src, dst


def run_all(repeat=5, k=10, min_dest=20, verbose=True):
    """Exécute chaque requête `repeat` fois ; retourne {nom: {median_s, mean_s, rows}}."""
    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
    out = {}
    with driver.session() as s:
        src, dst = pick_endpoints(s)
        params = {"k": k, "min_dest": min_dest, "src": src, "dst": dst}
        for name, (title, cypher) in QUERIES.items():
            times, rows = [], []
            for _ in range(repeat):
                t0 = time.perf_counter()
                rows = [r.data() for r in s.run(cypher, **params)]
                times.append(time.perf_counter() - t0)
            out[name] = {"title": title, "median_s": statistics.median(times),
                         "mean_s": statistics.mean(times), "n_rows": len(rows)}
            if verbose:
                print(f"\n== {title}\n   médiane {out[name]['median_s']*1000:.1f} ms ({repeat} exécutions)")
                for r in rows[:5]:
                    print("  ", r)
    driver.close()
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--repeat", type=int, default=5)
    ap.add_argument("--k", type=int, default=10)
    ap.add_argument("--min-dest", type=int, default=20)
    a = ap.parse_args()
    run_all(a.repeat, a.k, a.min_dest)
