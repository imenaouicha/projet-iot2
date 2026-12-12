import time
import statistics
import pandas as pd
from pymongo import MongoClient
from neo4j import GraphDatabase
import redis
from common import MONGO_URI, MONGO_DB, MONGO_COLL, NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD, REDIS_HOST, REDIS_PORT

REPEAT = 3

def run_bench():
    results = []
    client = MongoClient(MONGO_URI)
    mongo_coll = client[MONGO_DB][MONGO_COLL]
    
    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
    r = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)

    # --- Opération 1 : Compter les flux (équivalent à Count Documents) ---
    print("Benchmark : Compter les flux...")
    
    # MongoDB
    times_mongo = []
    for _ in range(REPEAT):
        t0 = time.perf_counter()
        mongo_res = mongo_coll.count_documents({})
        times_mongo.append(time.perf_counter() - t0)
    results.append({"Base": "MongoDB", "Operation": "Count Flows", "Median_s": statistics.median(times_mongo), "Result": mongo_res})

    # Neo4j (somme des propriétés flows)
    times_neo = []
    with driver.session() as s:
        for _ in range(REPEAT):
            t0 = time.perf_counter()
            neo_res = s.run("MATCH ()-[c:COMMUNICATES_WITH]->() RETURN sum(c.flows) AS total").single()["total"]
            times_neo.append(time.perf_counter() - t0)
    results.append({"Base": "Neo4j", "Operation": "Count Flows (sum)", "Median_s": statistics.median(times_neo), "Result": neo_res})

    # Redis (somme des compteurs globaux)
    times_redis = []
    for _ in range(REPEAT):
        t0 = time.perf_counter()
        keys = r.keys("iot:60s:*:flows")
        redis_res = sum(int(v) for v in r.mget(keys)) if keys else 0
        times_redis.append(time.perf_counter() - t0)
    results.append({"Base": "Redis", "Operation": "Count Flows (sum)", "Median_s": statistics.median(times_redis), "Result": redis_res})

    # --- Opération 2 : Top 10 IP sources ---
    print("Benchmark : Top 10 IP sources...")
    
    # MongoDB (aggregation)
    times_mongo = []
    for _ in range(REPEAT):
        t0 = time.perf_counter()
        pipe = [{"$group": {"_id": "$src_ip", "count": {"$sum": 1}}}, {"$sort": {"count": -1}}, {"$limit": 10}]
        mongo_res = len(list(mongo_coll.aggregate(pipe)))
        times_mongo.append(time.perf_counter() - t0)
    results.append({"Base": "MongoDB", "Operation": "Top 10 Src IPs", "Median_s": statistics.median(times_mongo), "Result": mongo_res})

    # Neo4j (top degré sortant)
    times_neo = []
    with driver.session() as s:
        for _ in range(REPEAT):
            t0 = time.perf_counter()
            neo_res = len(list(s.run("MATCH (h:Host)-[c:COMMUNICATES_WITH]->() RETURN h.ip, sum(c.flows) as total ORDER BY total DESC LIMIT 10")))
            times_neo.append(time.perf_counter() - t0)
    results.append({"Base": "Neo4j", "Operation": "Top 10 Src IPs", "Median_s": statistics.median(times_neo), "Result": neo_res})

    # Redis (ZREVRANGE)
    times_redis = []
    for _ in range(REPEAT):
        t0 = time.perf_counter()
        keys = r.keys("iot:60s:*:top_src")
        if keys:
            r.zunionstore("iot:tmp:global_top", keys)
            redis_res = len(r.zrevrange("iot:tmp:global_top", 0, 9))
            r.delete("iot:tmp:global_top")
        else:
            redis_res = 0
        times_redis.append(time.perf_counter() - t0)
    results.append({"Base": "Redis", "Operation": "Top 10 Src IPs", "Median_s": statistics.median(times_redis), "Result": redis_res})

    driver.close()
    client.close()
    
    # Sauvegarde
    df = pd.DataFrame(results)
    df.to_csv("results/benchmark.csv", index=False)
    
    with open("results/benchmark.md", "w", encoding="utf-8") as f:
        f.write("# Résultats du Benchmark (Comparaisons Équivalentes)\n\n")
        f.write("Comparaison des temps médians sur 3 exécutions (8 millions de lignes).\n\n")
        f.write(df.to_markdown(index=False))
        
    print("\nBenchmark terminé ! Fichiers générés.")

if __name__ == "__main__":
    run_bench()
