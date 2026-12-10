"""SIMULATION DE STREAMING HISTORIQUE avec Redis Streams.

Les flux d'IoT-23 sont des données archivées : ce script les REJOUE dans un stream Redis (producteur) puis les
consomme avec un consumer group (détection simple par seuil). Ce n'est pas une capture réseau en temps réel.

  python redis_streams.py reset
  python redis_streams.py produce --speed 3600 --limit 500000   # 3600 s de trafic archivé rejouées par seconde
  python redis_streams.py consume                                 # consomme, reprend les messages non acquittés
  python redis_streams.py verify                                  # produits / consommés / en attente

Limite du stream : un stream Redis vit en mémoire. `--maxlen N` (défaut 1 000 000) tronque les plus anciens
messages si le producteur dépasse N entrées non encore supprimées : ils sont alors PERDUS pour le consommateur
(la perte est mesurée et rapportée). Pour rejouer plus de N flux, lancer le consommateur en même temps ou rejouer
un sous-ensemble (--limit) ; `--maxlen 0` désactive la limite (attention à la mémoire : ~250 octets par flux).

Garanties : consommation 'au moins une fois' avec traitement + XACK dans une même transaction MULTI/EXEC ; au
démarrage, le consommateur reprend ses messages en attente (PEL) puis récupère ceux des consommateurs inactifs
(XAUTOCLAIM, inactivité > --min-idle-ms).
"""
import argparse
import os
import time

import redis

import common
from common import REDIS_HOST, REDIS_PORT, add_source_args, iter_chunks

STREAM = "iot:flows"
GROUP = "detectors"
META = "iot:stream:meta"   # hash : produced (cumul des XADD)
LIVE_W = 10  # fenêtre (s) du détecteur
ALERT_THRESHOLD = int(os.getenv("ALERT_THRESHOLD", "100"))  # flux d'une même source par fenêtre LIVE_W


def client(timeout=120):
    return redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True, socket_timeout=timeout,
                       socket_connect_timeout=5, health_check_interval=30)


def reset(r):
    r.delete(STREAM, META, "iot:alerts", "iot:live:total")
    for k in r.scan_iter(match="iot:live:*"):
        r.delete(k)


def produce(r, chunks, speed=0.0, maxlen=1_000_000, batch=500):
    """Rejoue les flux (triés par ts à l'intérieur de chaque chunk). speed=0 : aussi vite que possible ;
    speed=N : N secondes de trafic archivé par seconde réelle (horloge cible, pas de dérive).
    maxlen=None ou 0 : pas de troncature. Retourne aussi la perte due à la troncature."""
    len_before = r.xlen(STREAM)
    n, ts0, last_ts, pending = 0, None, None, 0
    t0 = time.perf_counter()
    pipe = r.pipeline(transaction=False)
    ml = maxlen or None

    def send():
        nonlocal pending
        if speed > 0 and ts0 is not None and last_ts is not None:
            wait = t0 + max(0.0, last_ts - ts0) / speed - time.perf_counter()
            if wait > 0:
                time.sleep(wait)
        pipe.execute()
        pending = 0

    for df in chunks:
        for row in df.sort_values("ts").itertuples():
            if ts0 is None:
                ts0 = row.ts
            last_ts = row.ts
            fields = {"ts": row.ts, "src": row.src_ip, "dst": row.dst_ip, "dport": row.dst_port,
                      "proto": row.proto, "bytes": row.orig_bytes + row.resp_bytes, "label": row.label}
            pipe.xadd(STREAM, fields, maxlen=ml, approximate=True if ml else False)
            pending += 1
            n += 1
            if pending >= batch:
                send()
    if pending:
        send()
    r.hincrby(META, "produced", n)
    dt = time.perf_counter() - t0
    len_after = r.xlen(STREAM)
    return {"events": n, "seconds": dt, "events_per_s": n / dt if dt else 0, "maxlen": ml,
            "stream_len": len_after, "trimmed": max(0, len_before + n - len_after),
            "speed": speed, "mode": "simulation de streaming historique (rejeu)"}


def _process(r, msgs, alerts):
    """Traite un lot : compteurs + XACK en une transaction, puis détection. Retourne (traités, perdus)."""
    ids, lost, ok = [], [], []
    for mid, f in msgs:
        ids.append(mid)
        if f is None:            # entrée supprimée du stream (troncature) mais encore dans la PEL
            lost.append(mid)
        else:
            ok.append((mid, f))
    if not ids:
        return 0, 0
    pipe = r.pipeline(transaction=True)
    for _, f in ok:
        win = int(float(f["ts"]) // LIVE_W * LIVE_W)
        ck = f"iot:live:{LIVE_W}s:{win}:src"
        pipe.zincrby(ck, 1, f["src"])
        pipe.expire(ck, 3600)
        pipe.incr("iot:live:total")
        pipe.incr(f"iot:live:label:{f['label']}")
    if lost:
        pipe.incrby("iot:live:lost", len(lost))
    pipe.xack(STREAM, GROUP, *ids)
    pipe.execute()
    # détection : une vérification par (source, fenêtre) distinct du lot
    todo = list({(f["src"], int(float(f["ts"]) // LIVE_W * LIVE_W)) for _, f in ok} - alerts)
    if todo:
        zp = r.pipeline(transaction=False)
        for src, win in todo:
            zp.zscore(f"iot:live:{LIVE_W}s:{win}:src", src)
        for (src, win), score in zip(todo, zp.execute()):
            if (score or 0) >= ALERT_THRESHOLD:
                alerts.add((src, win))
                r.sadd("iot:alerts", src)
    return len(ok), len(lost)


def recover_pending(r, consumer, alerts, count=500, min_idle_ms=60_000):
    """1) reprend les messages déjà livrés à ce consumer mais non acquittés ; 2) récupère (XAUTOCLAIM) ceux
    d'autres consumers restés inactifs plus de min_idle_ms. Retourne le nombre de messages repris."""
    done = 0
    while True:
        resp = r.xreadgroup(GROUP, consumer, {STREAM: "0"}, count=count)
        msgs = resp[0][1] if resp else []
        if not msgs:
            break
        done += sum(_process(r, msgs, alerts))
    cursor = "0-0"
    try:
        while True:
            res = r.xautoclaim(STREAM, GROUP, consumer, min_idle_ms, start_id=cursor, count=count)
            cursor, msgs = res[0], res[1]
            if msgs:
                done += sum(_process(r, msgs, alerts))
            if str(cursor) in ("0-0", "0"):
                break
    except redis.ResponseError:      # Redis < 6.2 : pas de XAUTOCLAIM
        pass
    return done


def consume(r, count=500, idle_exit_s=3, consumer="c1", min_idle_ms=60_000):
    """Lit via un consumer group (XREADGROUP + XACK), compte par source et fenêtre, lève des alertes.
    Reprend d'abord les messages non acquittés. Sort après idle_exit_s sans nouveau message."""
    try:
        r.xgroup_create(STREAM, GROUP, id="0", mkstream=True)
    except redis.ResponseError as e:
        if "BUSYGROUP" not in str(e):
            raise
    alerts = set()
    t_start = time.perf_counter()
    last_msg = t_start
    recovered = recover_pending(r, consumer, alerts, count, min_idle_ms)
    if recovered:
        last_msg = time.perf_counter()
    n = lost = 0
    while True:
        resp = r.xreadgroup(GROUP, consumer, {STREAM: ">"}, count=count, block=1000)
        if not resp:
            if time.perf_counter() - last_msg > idle_exit_s:
                break
            continue
        for _, msgs in resp:
            ok, bad = _process(r, msgs, alerts)
            n, lost = n + ok, lost + bad
        last_msg = time.perf_counter()
    dt = max(last_msg - t_start, 1e-9)    # durée jusqu'au dernier message traité (sans l'attente finale)
    total = n + recovered
    return {"events": n, "recovered_pending": recovered, "lost_entries": lost, "total_processed": total,
            "seconds": dt, "events_per_s": total / dt,
            "alert_sources": sorted(r.smembers("iot:alerts"))[:10], "n_alert_sources": r.scard("iot:alerts"),
            "mode": "simulation de streaming historique (rejeu)"}


def verify(r) -> dict:
    """Produits / consommés / en attente / tronqués. ok = tout ce qui a été produit a été traité."""
    produced = int(r.hget(META, "produced") or 0)
    consumed = int(r.get("iot:live:total") or 0)
    lost = int(r.get("iot:live:lost") or 0)
    try:
        pending = r.xpending(STREAM, GROUP)["pending"]
    except redis.ResponseError:
        pending = None            # groupe inexistant : rien n'a été consommé
    xlen = r.xlen(STREAM)
    labels = {lab: int(r.get(f"iot:live:label:{lab}") or 0) for lab in common.LABELS}
    checks = {"produits == consommes": produced == consumed,
              "aucun message en attente (non acquitté)": pending == 0 if pending is not None else False,
              "somme labels live == consommes": sum(labels.values()) == consumed,
              "aucune entrée perdue (troncature)": lost == 0}
    return {"produced": produced, "consumed": consumed, "pending": pending, "stream_len": xlen,
            "lost_entries": lost, "labels": labels, "checks": checks, "ok": all(checks.values()),
            "explication_ecart": None if produced == consumed else
            "produits != consommés : consommateur arrêté trop tôt, ou stream tronqué par --maxlen "
            "(voir lost_entries / trimmed du producteur)"}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=["produce", "consume", "reset", "verify"])
    add_source_args(ap)
    ap.add_argument("--speed", type=float, default=0.0)
    ap.add_argument("--maxlen", type=int, default=1_000_000, help="taille max du stream (0 = illimité)")
    ap.add_argument("--consumer", default="c1")
    ap.add_argument("--min-idle-ms", type=int, default=60_000)
    ap.add_argument("--sort-ts", action="store_true", help="(mongo) tri chronologique côté serveur")
    a = ap.parse_args()
    common.prepare_source(a)
    r = client()
    if a.action == "reset":
        reset(r)
        print("Stream, méta et compteurs live supprimés")
    elif a.action == "produce":
        print(produce(r, iter_chunks(a.source, a.path, a.limit, sort_ts=a.sort_ts), a.speed, a.maxlen))
        st = common.get_stats()
        print(f"lus {st['rows_in']}, rejetés {st['rejected_total']} {st['rejected']}")
    elif a.action == "consume":
        print(consume(r, consumer=a.consumer, min_idle_ms=a.min_idle_ms))
        print(verify(r))
    else:
        print(verify(r))
