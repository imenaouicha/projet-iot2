"""Rejeu des flux via Redis Streams (producteur) + consommation par groupe (détection simple par seuil).

  python redis_streams.py produce --speed 3600     # 1 h de trafic rejoué en ~1 s
  python redis_streams.py consume                  # consomme, met à jour des compteurs, lève des alertes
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
    """Lit via un consumer group (XREADGROUP + XACK), compte par source et fenêtre, lève des alertes."""
    try:
        r.xgroup_create(STREAM, GROUP, id="0", mkstream=True)
    except redis.ResponseError as e:
        if "BUSYGROUP" not in str(e):
            raise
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
                win = int(float(f["ts"]) // LIVE_W * LIVE_W)
                ck = f"iot:live:{LIVE_W}s:{win}:src"
                pipe.zincrby(ck, 1, f["src"])
                pipe.expire(ck, 3600)
                pipe.incr("iot:live:total")
                pipe.incr(f"iot:live:label:{f['label']}")
        pipe.xack(STREAM, GROUP, *ids)
        pipe.execute()
        n += len(ids)
        # détection : une seule vérification par (source, fenêtre) distinct du lot, en pipeline
        todo = {(f["src"], int(float(f["ts"]) // LIVE_W * LIVE_W))
                for _, msgs in resp for _, f in msgs} - alerts
        todo = list(todo)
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


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("action", choices=["produce", "consume", "reset"])
    add_source_args(ap)
    ap.add_argument("--speed", type=float, default=0.0)
    a = ap.parse_args()
    r = client()
    if a.action == "reset":
        r.delete(STREAM, "iot:alerts", "iot:live:total", "iot:live:label:Malicious", "iot:live:label:Benign")
        for k in r.scan_iter(match="iot:live:*"):
            r.delete(k)
        print("Stream et compteurs live supprimés")
    elif a.action == "produce":
        print(produce(r, iter_chunks(a.source, a.path, a.limit), a.speed))
    else:
        print(consume(r))
