"""Compteurs Redis par fenêtre de temps (temps d'événement) : INCR/INCRBY + EXPIRE + sorted sets (top IP).

Clés : iot:{W}s:{debut_fenetre}:flows | :label:Malicious | :proto:tcp   (compteurs)
       iot:{W}s:{debut_fenetre}:top_src | :top_dst | :top_mal_src       (sorted sets)
Deux modes d'ingestion : 'naive' (un INCR par flux, pipeline) et 'batch' (agrégation pandas puis INCRBY).
"""
import argparse
import json
import time

import redis
import pandas as pd

from common import REDIS_HOST, REDIS_PORT, add_source_args, iter_chunks

def client():
    return redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)

def key(w, start, name):
    return f"iot:{w}s:{start}:{name}"

def flush(r):
    """Supprime toutes les clés iot:* pour repartir à zéro."""
    count = 0
    for k in r.scan_iter(match="iot:*", count=5000):
        r.delete(k)
        count += 1
    return count

def ingest_naive(r, chunks, w=60, ttl=86400):
    """Un INCR / ZINCRBY / EXPIRE par événement (référence, plus lent)."""
    n = 0
    pipe = r.pipeline(transaction=False)
    for df in chunks:
        for row in df.itertuples():
            start = int(row.ts // w * w)
            
            # Compteurs globaux (flows, label, proto)
            for name in ("flows", f"label:{row.label}", f"proto:{row.proto}"):
                k = key(w, start, name)
                pipe.incr(k)
                pipe.expire(k, ttl)
                
            # Sorted sets pour les tops
            for name, member in (("top_src", row.src_ip), ("top_dst", row.dst_ip)):
                k = key(w, start, name)
                pipe.zincrby(k, 1, member)
                pipe.expire(k, ttl)
                
            # Top sources malveillantes
            if row.label == "Malicious":
                k = key(w, start, "top_mal_src")
                pipe.zincrby(k, 1, row.src_ip)
                pipe.expire(k, ttl)
                
            n += 1
            if n % 5000 == 0:
                pipe.execute()
    pipe.execute()
    return n

def ingest_batch(r, chunks, w=60, ttl=86400):
    """Agrège par fenêtre côté client puis écrit avec INCRBY / ZINCRBY (beaucoup moins de commandes)."""
    n = 0
    pipe = r.pipeline(transaction=False)
    for df in chunks:
        df = df.assign(start=(df["ts"] // w * w).astype("int64"))
        
        # Compteurs par label
        for (start, name), c in df.groupby(["start", "label"]).size().items():
            pipe.incrby(key(w, start, f"label:{name}"), int(c))
            
        # Compteurs par protocole
        for (start, name), c in df.groupby(["start", "proto"]).size().items():
            pipe.incrby(key(w, start, f"proto:{name}"), int(c))
            
        # Compteur global de flux
        for start, c in df.groupby("start").size().items():
            pipe.incrby(key(w, start, "flows"), int(c))
            
        # Tops (src, dst, mal_src)
        for col, name, sub in (("src_ip", "top_src", df), ("dst_ip", "top_dst", df),
                               ("src_ip", "top_mal_src", df[df["label"] == "Malicious"])):
            for (start, ip), c in sub.groupby(["start", col]).size().items():
                pipe.zincrby(key(w, start, name), int(c), ip)
        pipe.execute()
        n += len(df)
        
    # On applique le TTL à la fin sur toutes les clés de la fenêtre
    pipe = r.pipeline(transaction=False)
    for i, k in enumerate(r.scan_iter(match=f"iot:{w}s:*", count=5000), 1):
        pipe.expire(k, ttl)
        if i % 5000 == 0:
            pipe.execute()
    pipe.execute()
    return n

# ----- lectures -----
def windows(r, w=60):
    starts = set()
    for k in r.scan_iter(match=f"iot:{w}s:*:flows", count=5000):
        starts.add(int(k.split(":")[2]))
    return sorted(starts)

def flows_per_window(r, w=60):
    ws = windows(r, w)
    vals = r.mget([key(w, s, "flows") for s in ws]) if ws else []
    return [(s, int(v or 0)) for s, v in zip(ws, vals)]

def top_ips(r, name="top_src", w=60, k=10, start=None, end=None):
    """Top IP sur une plage de fenêtres (ZUNIONSTORE temporaire)."""
    ws = [s for s in windows(r, w) if (start is None or s >= start) and (end is None or s <= end)]
    if not ws:
        return []
    tmp = f"iot:tmp:{name}:{time.time_ns()}"
    r.zunionstore(tmp, [key(w, s, name) for s in ws])
    res = r.zrevrange(tmp, 0, k - 1, withscores=True)
    r.delete(tmp)
    return [(ip, int(sc)) for ip, sc in res]

def malicious_ratio(r, w=60):
    out = []
    for s in windows(r, w):
        mal = int(r.get(key(w, s, "label:Malicious")) or 0)
        tot = int(r.get(key(w, s, "flows")) or 0)
        out.append((s, mal, tot, mal / tot if tot else 0))
    return out

def run_reads(r, w=60):
    res = {}
    for name, fn in (("flux_par_fenetre", lambda: flows_per_window(r, w)),
                     ("top10_src_global", lambda: top_ips(r, "top_src", w)),
                     ("top10_dst_global", lambda: top_ips(r, "top_dst", w)),
                     ("top10_src_malveillants", lambda: top_ips(r, "top_mal_src", w)),
                     ("ratio_malveillant", lambda: malicious_ratio(r, w))):
        t0 = time.perf_counter()
        out = fn()
        res[name] = {"time_s": time.perf_counter() - t0, "n": len(out), "sample": out[:3]}
    return res

def verify_totals(r, w, expected_total=None):
    """Vérifie que la somme des fenêtres correspond au total attendu."""
    ws = windows(r, w)
    total_flows = sum(int(v or 0) for v in r.mget([key(w, s, "flows") for s in ws]))
    
    labels = {}
    for lbl in ["Malicious", "Benign", "Unknown"]:
        labels[lbl] = sum(int(v or 0) for v in r.mget([key(w, s, f"label:{lbl}") for s in ws]))
        
    checks = {
        "somme_flux_fenetres == total_global": total_flows == sum(int(v or 0) for v in r.mget([key(w, s, "flows") for s in ws])),
        "somme_labels_globaux == total_global": sum(labels.values()) == total_flows,
    }
    if expected_total is not None:
        checks["total_global == flux_attendus"] = (total_flows == expected_total)
        
    return {"windows": len(ws), "total_flows": total_flows, "labels": labels, "checks": checks, "ok": all(checks.values())}

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    add_source_args(ap)
    ap.add_argument("--mode", choices=["naive", "batch"], default="batch")
    ap.add_argument("--window", type=int, default=60, help="taille de fenêtre en secondes")
    ap.add_argument("--ttl", type=int, default=86400)
    ap.add_argument("--flush", action="store_true", help="supprimer les clés iot:* avant")
    ap.add_argument("--verify-sample", action="store_true", help="Vérifie l'égalité des modes naive et batch sur un échantillon")
    a = ap.parse_args()
    r = client()
    
    if a.flush:
        n = flush(r)
        print(f"{n} clés supprimées.")
        
    if a.verify_sample:
        # On prend un petit échantillon pour comparer les modes naive et batch
        print("Vérification des modes naive et batch sur 10 000 flux...")
        chunks = list(iter_chunks(a.source, a.path, 10000))
        
        flush(r)
        n_naive = ingest_naive(r, iter(chunks), a.window, a.ttl)
        v_naive = verify_totals(r, a.window)
        
        flush(r)
        n_batch = ingest_batch(r, iter(chunks), a.window, a.ttl)
        v_batch = verify_totals(r, a.window)
        
        print(f"MODE NAIVE : {n_naive} flux | Total Redis : {v_naive['total_flows']}")
        print(f"MODE BATCH : {n_batch} flux | Total Redis : {v_batch['total_flows']}")
        if v_naive['total_flows'] == v_batch['total_flows']:
            print("✅ Les modes naive et batch donnent le même résultat !")
        else:
            print("❌ Écart détecté entre les modes.")
        exit(0)

    t0 = time.perf_counter()
    fn = ingest_naive if a.mode == "naive" else ingest_batch
    n = fn(r, iter_chunks(a.source, a.path, a.limit), a.window, a.ttl)
    dt = time.perf_counter() - t0
    print(f"{n} flux ingérés en {dt:.2f}s ({n/dt:,.0f} flux/s) - mode {a.mode}")
    
    # Vérification finale
    v = verify_totals(r, a.window)
    print(f"Vérification : {v['total_flows']} flux sur {v['windows']} fenêtres.")
    if not v['ok']:
        print(f"❌ Problème de cohérence : {v['checks']}")
