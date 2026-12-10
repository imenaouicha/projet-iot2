import time
import pandas as pd
from pymongo import MongoClient
from neo4j import GraphDatabase
import redis
from common import MONGO_URI, MONGO_DB, MONGO_COLL, NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD, REDIS_HOST, REDIS_PORT

def bench_mongo():
    print("Benchmark MongoDB...")
    client = MongoClient(MONGO_URI)
    coll = client[MONGO_DB][MONGO_COLL]
    t0 = time.perf_counter()
    # On compte les documents de manière rapide (estimée)
    res = coll.estimated_document_count()
    dt = time.perf_counter() - t0
    return {"Base": "MongoDB", "Operation": "Estimated Count", "Time_s": dt, "Rows": res}

def bench_neo4j():
    print("Benchmark Neo4j...")
    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
    t0 = time.perf_counter()
    with driver.session() as s:
        res = s.run("MATCH (h:Host) RETURN count(h) AS nb").single()["nb"]
    dt = time.perf_counter() - t0
    driver.close()
    return {"Base": "Neo4j", "Operation": "Count Hosts", "Time_s": dt, "Rows": res}

def bench_redis():
    print("Benchmark Redis...")
    r = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)
    t0 = time.perf_counter()
    # On cherche les clés qui existent vraiment (fenêtre de 60s)
    keys = r.keys("iot:60s:*:top_src")
    res = 0
    if keys:
        # On prend la première clé trouvée
        res = len(r.zrevrange(keys[0], 0, 9))
    dt = time.perf_counter() - t0
    return {"Base": "Redis", "Operation": "Top 10 Src IPs (ZREVRANGE)", "Time_s": dt, "Rows": res}

if __name__ == "__main__":
    results = []
    
    try: results.append(bench_mongo())
    except Exception as e: print("Erreur Mongo:", e)
    
    try: results.append(bench_neo4j())
    except Exception as e: print("Erreur Neo4j:", e)
    
    try: results.append(bench_redis())
    except Exception as e: print("Erreur Redis:", e)
    
    df = pd.DataFrame(results)
    df.to_csv("results/benchmark.csv", index=False)
    
    with open("results/benchmark.md", "w", encoding="utf-8") as f:
        f.write("# Résultats du Benchmark\n\n")
        f.write("Comparaison des temps d'exécution sur les 8 millions de lignes.\n\n")
        f.write(df.to_markdown(index=False))
        
    print("\nBenchmark terminé ! Fichiers benchmark.csv et benchmark.md générés.")
