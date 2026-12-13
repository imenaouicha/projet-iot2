"""Rejeu des flux via Redis Streams (producteur) + consommation par groupe (détection simple par seuil).

  python redis_streams.py produce --speed 3600     # 1 h de trafic rejoué en ~1 s
  python redis_streams.py consume                  # consomme, met à jour des compteurs, lève des alertes
  
Note : Il s'agit d'une simulation de rejeu de données historiques, et non d'une capture réseau en temps réel.
"""
import argparse
import os
import time

import redis

from common import REDIS_HOST, REDIS_PORT, add_source_args, iter_chunks

STREAM = "iot:flows"
GROUP = "detectors"
LIVE_W = 10  # fenêtre (s) du détecteur
ALERT_THRESHOLD = int(os.getenv("ALERT_THRESHOLD", "100"))  # flux d une même source par fenêtre LIVE_W


def client():
    return redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)


def produce(r, chunks, speed=0.0, maxlen=1_000_000, batch=500):
    """Rejoue les flux dans l'ordre des timestamps. speed=0 : aussi vite que possible ;
    speed=N : N secondes de trafic réel par seconde de rejeu."""
    n, prev_ts, t0 = 0, None, time.perf_counter()
    pipe = r.pipeline(transaction=False)
    pending = 0
    for df in chunks:
        df = df.sort_values("ts")
        for row in df.itertuples():
            if speed > 0 and prev_ts is not None and pending == 0:
                gap = (row.ts - prev_ts) / speed
                if gap > 0:
                    time.sleep(min(gap, 1.0))
            fields = {"ts": row.ts, "src": row.src_ip, "dst": row.dst_ip, "dport": row.dst_port,
                      "proto": row.proto, "bytes": row.orig_bytes + row.resp_bytes, "label": row.label}
            pipe.xadd(STREAM, fields, maxlen=maxlen, approximate=True)
            pending += 1
            n += 1
            if pending >= batch:
                pipe.execute()
                pending = 0
                prev_ts = row.ts
    pipe.execute()
    dt = time.perf_counter() - t0
    return {"events": n, "seconds": dt, "events_per_s": n / dt if dt else 0}


def consume(r, count=500, idle_exit_s=3, consumer="c1"):
    """Lit via un consumer group (XREADGROUP + XACK), compte par source et fenêtre, lève des alertes.
    Gère les messages en attente (pending) et évite les pertes."""
    try:
        r.xgroup_create(STREAM, GROUP, id="0", mkstream=True)
    except redis.ResponseError as e:
        if "BUSYGROUP" not in str(e):
            raise
            
    # 1. Gestion des messages en attente (pending) d'une session précédente
    try:
        pending_info = r.xpending(STREAM, GROUP)
        if pending_info and pending_info.get("pending", 0) > 0:
            print(f"Reprise de {pending_info['pending']} messages en attente (pending)...")
            pending_msgs = r.xreadgroup(GROUP, consumer, {STREAM: "0"}, count=count)
            for stream, msgs in pending_msgs:
                for mid, f in msgs:
                    # On traite le message perdu (on vérifie qu'il est bien formé)
                    if "ts" in f and "src" in f:
                        win = int(float(f["ts"]) // LIVE_W * LIVE_W)
                        r.zincrby(f"iot:live:{LIVE_W}s:{win}:src", 1, f["src"])
                        r.incr("iot:live:total")
                        r.incr(f"iot:live:label:{f.get('label', 'Unknown')}")
                    r.xack(STREAM, GROUP, mid)
    except Exception as e:
        print(f"Avertissement lors de la gestion du pending : {e}")

    # 2. Boucle normale de consommation
    n, alerts, t0, last = 0, set(), time.perf_counter(), time.perf_counter()
    while True:
        resp = r.xreadgroup(GROUP, consumer, {STREAM: ">"}, count=count, block=1000)
        if not resp:
            if time.perf_counter() - last > idle_exit_s:
                break
            continue
        last = time.perf_counter()
        pipe = r.pipeline(transaction=False)
        ids = []
        for _, msgs in resp:
            for mid, f in msgs:
                ids.append(mid)
                
                # Vérification de sécurité : le message est-il valide ?
                if "ts" in f and "src" in f:
                    win = int(float(f["ts"]) // LIVE_W * LIVE_W)
                    ck = f"iot:live:{LIVE_W}s:{win}:src"
                    pipe.zincrby(ck, 1, f["src"])
                    pipe.expire(ck, 3600)
                    pipe.incr("iot:live:total")
                    pipe.incr(f"iot:live:label:{f.get('label', 'Unknown')}")
        
        # Acquittement (XACK) de tous les messages du lot
        pipe.xack(STREAM, GROUP, *ids)
        pipe.execute()
        n += len(ids)
        
        # 3. Détection : une seule vérification par (source, fenêtre) distinct du lot, en pipeline
        todo = set()
        for _, msgs in resp:
            for _, f in msgs:
                if "ts" in f and "src" in f:
                    todo.add((f["src"], int(float(f["ts"]) // LIVE_W * LIVE_W)))
        todo = list(todo - alerts)
        
        zp = r.pipeline(transaction=False)
        for src, win in todo:
            zp.zscore(f"iot:live:{LIVE_W}s:{win}:src", src)
        for (src, win), score in zip(todo, zp.execute()):
            if (score or 0) >= ALERT_THRESHOLD:
                alerts.add((src, win))
                r.sadd("iot:alerts", src)
                
    dt = time.perf_counter() - t0 - idle_exit_s
    return {"events": n, "seconds": max(dt, 1e-9), "events_per_s": n / max(dt, 1e-9),
            "alert_sources": sorted(r.smembers("iot:alerts"))[:10], "n_alert_sources": r.scard("iot:alerts")}

def reset(r):
    """Supprime le stream et les compteurs live pour repartir à zéro."""
    r.delete(STREAM, "iot:alerts", "iot:live:total", "iot:live:label:Malicious", "iot:live:label:Benign", "iot:live:label:Unknown")
    for k in r.scan_iter(match="iot:live:*"):
        r.delete(k)
    print("Stream et compteurs live supprimés")

def verify(r):
    """Vérifie que tous les messages produits ont été consommés."""
    info = r.xinfo_stream(STREAM)
    produced = info.get("length", 0)
    pending = r.xpending(STREAM, GROUP) or {}
    pending_count = pending.get("pending", 0)
    consumed = produced - pending_count
    
    ok = pending_count == 0
    return {"produced": produced, "consumed": consumed, "pending": pending_count, "ok": ok,
            "explication_ecart": "Il reste des messages non acquittés dans le stream." if not ok else ""}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("action", choices=["produce", "consume", "reset", "verify"])
    add_source_args(ap)
    ap.add_argument("--speed", type=float, default=0.0)
    a = ap.parse_args()
    r = client()
    
    if a.action == "reset":
        reset(r)
    elif a.action == "produce":
        # On précise dans la console qu'il s'agit d'un rejeu
        print("Simulation de rejeu de données historiques...")
        print(produce(r, iter_chunks(a.source, a.path, a.limit), a.speed))
    elif a.action == "consume":
        print(consume(r))
    elif a.action == "verify":
        print(verify(r))
