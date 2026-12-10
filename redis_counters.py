"""Compteurs Redis par fenêtre de temps (temps d'événement) : INCRBY + sorted sets (top IP) + totaux vérifiables.

Clés par fenêtre : iot:{W}s:{debut}:flows | :label:Malicious|Benign|Unknown | :proto:tcp   (compteurs)
                   iot:{W}s:{debut}:top_src | :top_dst | :top_mal_src                       (sorted sets)
Clés globales    : iot:total:{W}s:flows | :label:* | :proto:* | :top_src | :top_dst | :top_mal_src
                   iot:index:{W}s  (sorted set des débuts de fenêtre : évite tout SCAN du keyspace)
Écriture : chaque clé reçoit son EXPIRE une seule fois, à sa création (pas de SCAN final, pas d'EXPIRE par événement).
Lecture  : top global = ZREVRANGE sur la clé globale ; top sur une plage = ZUNIONSTORE par groupes de GROUP_SIZE
           fenêtres (commandes courtes, pas de blocage prolongé de Redis ni de timeout).
Modes d'ingestion : 'batch' (agrégation pandas puis INCRBY, mode normal) et 'naive' (une commande par flux :
référence de comparaison, limitée à un échantillon).
"""
import argparse
import json
import time

import redis

import common
from common import LABELS, REDIS_HOST, REDIS_PORT, add_source_args, iter_chunks

GROUP_SIZE = 200          # fenêtres par ZUNIONSTORE
MGET_CHUNK = 10_000
MAX_PIPE_CMDS = 20_000    # commandes max par pipeline avant envoi
NAIVE_MAX = 200_000       # le mode naïf refuse de dépasser ce nombre de flux (sauf --force-naive)


def client(timeout=120):
    return redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True, socket_timeout=timeout,
                       socket_connect_timeout=5, health_check_interval=30)


def key(w, start, name):
    return f"iot:{w}s:{start}:{name}"


def tkey(w, name):
    return f"iot:total:{w}s:{name}"


def index_key(w):
    return f"iot:index:{w}s"


def flush(r):
    """Supprime uniquement les clés des compteurs (pas le stream iot:flows ni iot:live:*)."""
    n, pipe = 0, r.pipeline(transaction=False)
    for pattern in ("iot:[0-9]*s:*", "iot:total:*", "iot:index:*", "iot:tmp:*"):
        for k in r.scan_iter(match=pattern, count=5000):
            pipe.unlink(k)
            n += 1
            if n % 5000 == 0:
                pipe.execute()
    pipe.execute()
    return n


class _Writer:
    """Pipeline qui pose l'EXPIRE une seule fois par clé (à la première écriture) et s'envoie par paquets."""

    def __init__(self, r, ttl):
        self.r, self.ttl, self.pipe, self.n, self.seen = r, ttl, r.pipeline(transaction=False), 0, set()

    def _touch(self, k):
        if k not in self.seen:
            self.seen.add(k)
            self.pipe.expire(k, self.ttl)
            self.n += 1

    def _after(self):
        self.n += 1
        if self.n >= MAX_PIPE_CMDS:
            self.flush()

    def incrby(self, k, c):
        self.pipe.incrby(k, c)
        self._touch(k)
        self._after()

    def zincrby(self, k, c, member):
        self.pipe.zincrby(k, c, member)
        self._touch(k)
        self._after()

    def zadd(self, k, mapping):
        self.pipe.zadd(k, mapping)
        self._touch(k)
        self._after()

    def flush(self):
        if self.n:
            self.pipe.execute()
            self.n = 0


def ingest_naive(r, chunks, w=60, ttl=86400):
    """Référence : une commande INCR/ZINCRBY par flux et par clé (aucune agrégation client). Écrit les mêmes clés
    que 'batch'. À réserver à un échantillon."""
    wr, n, starts = _Writer(r, ttl), 0, set()
    for df in chunks:
        for row in df.itertuples():
            start = int(row.ts // w * w)
            if start not in starts:
                starts.add(start)
                wr.zadd(index_key(w), {str(start): start})
            wr.incrby(key(w, start, "flows"), 1)
            wr.incrby(key(w, start, f"label:{row.label}"), 1)
            wr.incrby(key(w, start, f"proto:{row.proto}"), 1)
            wr.incrby(tkey(w, "flows"), 1)
            wr.incrby(tkey(w, f"label:{row.label}"), 1)
            wr.incrby(tkey(w, f"proto:{row.proto}"), 1)
            for name, member in (("top_src", row.src_ip), ("top_dst", row.dst_ip)):
                wr.zincrby(key(w, start, name), 1, member)
                wr.zincrby(tkey(w, name), 1, member)
            if row.label == "Malicious":
                wr.zincrby(key(w, start, "top_mal_src"), 1, row.src_ip)
                wr.zincrby(tkey(w, "top_mal_src"), 1, row.src_ip)
            n += 1
    wr.flush()
    return n


def ingest_batch(r, chunks, w=60, ttl=86400):
    """Agrège par fenêtre côté client (pandas) puis écrit avec INCRBY / ZINCRBY."""
    wr, n = _Writer(r, ttl), 0
    for df in chunks:
        if df.empty:
            continue
        df = df.assign(start=(df["ts"] // w * w).astype("int64"))
        starts = df["start"].unique()
        wr.zadd(index_key(w), {str(int(s)): int(s) for s in starts})
        for (start, lab), c in df.groupby(["start", "label"]).size().items():
            wr.incrby(key(w, start, f"label:{lab}"), int(c))
        for (start, proto), c in df.groupby(["start", "proto"]).size().items():
            wr.incrby(key(w, start, f"proto:{proto}"), int(c))
        for start, c in df.groupby("start").size().items():
            wr.incrby(key(w, start, "flows"), int(c))
        # totaux globaux (vérifiables, et top global sans ZUNIONSTORE)
        wr.incrby(tkey(w, "flows"), len(df))
        for lab, c in df.groupby("label").size().items():
            wr.incrby(tkey(w, f"label:{lab}"), int(c))
        for proto, c in df.groupby("proto").size().items():
            wr.incrby(tkey(w, f"proto:{proto}"), int(c))
        mal = df[df["label"] == "Malicious"]
        for col, name, sub in (("src_ip", "top_src", df), ("dst_ip", "top_dst", df), ("src_ip", "top_mal_src", mal)):
            for (start, ip), c in sub.groupby(["start", col]).size().items():
                wr.zincrby(key(w, start, name), int(c), ip)
            for ip, c in sub.groupby(col).size().items():
                wr.zincrby(tkey(w, name), int(c), ip)
        n += len(df)
    wr.flush()
    return n


# ----- lectures -----
def windows(r, w=60, start=None, end=None):
    """Débuts de fenêtres triés (via l'index ; repli SCAN pour des données ingérées sans index)."""
    ik = index_key(w)
    if r.exists(ik):
        return [int(float(x)) for x in r.zrangebyscore(ik, "-inf" if start is None else start,
                                                       "+inf" if end is None else end)]
    out = set()
    for k in r.scan_iter(match=f"iot:{w}s:*:flows", count=5000):
        s = int(k.split(":")[2])
        if (start is None or s >= start) and (end is None or s <= end):
            out.add(s)
    return sorted(out)


def _mget(r, keys):
    out = []
    for i in range(0, len(keys), MGET_CHUNK):
        out.extend(r.mget(keys[i:i + MGET_CHUNK]))
    return out


def flows_per_window(r, w=60):
    ws = windows(r, w)
    return [(s, int(v or 0)) for s, v in zip(ws, _mget(r, [key(w, s, "flows") for s in ws]))]


def _union_top(r, name, w, ws, k):
    """ZUNIONSTORE par groupes de GROUP_SIZE fenêtres, cumulés dans une clé temporaire (supprimée ensuite)."""
    tmp = f"iot:tmp:{name}:{time.time_ns()}"
    try:
        for i in range(0, len(ws), GROUP_SIZE):
            keys = [key(w, s, name) for s in ws[i:i + GROUP_SIZE]]
            r.zunionstore(tmp, keys if i == 0 else [tmp] + keys)
        return r.zrevrange(tmp, 0, k - 1, withscores=True)
    finally:
        r.unlink(tmp)


def top_ips(r, name="top_src", w=60, k=10, start=None, end=None, force_union=False):
    """Top IP. Sans plage : clé globale (O(log N)). Avec plage (ou force_union) : union par groupes."""
    if start is None and end is None and not force_union and r.exists(tkey(w, name)):
        res = r.zrevrange(tkey(w, name), 0, k - 1, withscores=True)
    else:
        ws = windows(r, w, start, end)
        res = _union_top(r, name, w, ws, k) if ws else []
    return [(ip, int(sc)) for ip, sc in res]


def malicious_ratio(r, w=60):
    ws = windows(r, w)
    mal = _mget(r, [key(w, s, "label:Malicious") for s in ws])
    tot = _mget(r, [key(w, s, "flows") for s in ws])
    return [(s, int(m or 0), int(t or 0), (int(m or 0) / int(t) if t and int(t) else 0))
            for s, m, t in zip(ws, mal, tot)]


READS = {
    "flux_par_fenetre": lambda r, w: flows_per_window(r, w),
    "top10_src_global": lambda r, w: top_ips(r, "top_src", w),
    "top10_dst_global": lambda r, w: top_ips(r, "top_dst", w),
    "top10_src_malveillants": lambda r, w: top_ips(r, "top_mal_src", w),
    "ratio_malveillant": lambda r, w: malicious_ratio(r, w),
}


def run_reads(r, w=60):
    res = {}
    for name, fn in READS.items():
        t0 = time.perf_counter()
        out = fn(r, w)
        res[name] = {"time_s": time.perf_counter() - t0, "n": len(out), "sample": out[:3]}
    return res


def verify_totals(r, w=60, expected=None) -> dict:
    """Vérifie la cohérence interne des compteurs et, si fourni, l'égalité avec le nombre de flux attendu."""
    ws = windows(r, w)
    sum_windows = sum(int(v or 0) for v in _mget(r, [key(w, s, "flows") for s in ws]))
    total = int(r.get(tkey(w, "flows")) or 0)
    labels = {lab: int(r.get(tkey(w, f"label:{lab}")) or 0) for lab in LABELS}
    protos = {k.split("proto:")[1]: int(r.get(k) or 0) for k in r.scan_iter(match=tkey(w, "proto:*"))}
    sum_window_labels = sum(int(v or 0) for lab in LABELS for v in _mget(r, [key(w, s, f"label:{lab}") for s in ws]))
    checks = {
        "somme_flux_fenetres == total_global": sum_windows == total,
        "somme_labels_globaux == total_global": sum(labels.values()) == total,
        "somme_labels_fenetres == total_global": sum_window_labels == total,
        "somme_protocoles == total_global": sum(protos.values()) == total,
        "total_global == flux_attendus": (total == expected) if expected is not None else None,
    }
    return {"windows": len(ws), "total_flows": total, "sum_window_flows": sum_windows, "labels": labels,
            "protocols": protos, "expected": expected, "checks": checks,
            "ok": all(v is not False for v in checks.values())}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    add_source_args(ap)
    ap.add_argument("--mode", choices=["naive", "batch"], default="batch")
    ap.add_argument("--window", type=int, default=60, help="taille de fenêtre en secondes")
    ap.add_argument("--ttl", type=int, default=86400)
    ap.add_argument("--flush", action="store_true", help="supprimer les clés des compteurs avant (recommandé)")
    ap.add_argument("--read", action="store_true", help="exécuter les lectures après l'ingestion")
    ap.add_argument("--force-naive", action="store_true", help="autoriser le mode naïf au-delà de NAIVE_MAX flux")
    a = ap.parse_args()
    common.prepare_source(a)
    if a.mode == "naive" and not a.force_naive and (a.limit is None or a.limit > NAIVE_MAX):
        raise SystemExit(f"Mode naïf limité à {NAIVE_MAX} flux : ajoute --limit <= {NAIVE_MAX} (ou --force-naive).")
    r = client()
    if a.flush:
        print(f"{flush(r)} clés supprimées")
    t0 = time.perf_counter()
    fn = ingest_naive if a.mode == "naive" else ingest_batch
    n = fn(r, iter_chunks(a.source, a.path, a.limit), a.window, a.ttl)
    dt = time.perf_counter() - t0
    st = common.get_stats()
    print(f"{n} flux ingérés en {dt:.2f}s ({n / dt:,.0f} flux/s) - mode {a.mode} ; lus {st['rows_in']}, "
          f"rejetés {st['rejected_total']} {st['rejected']} ; labels {st['labels']}")
    v = verify_totals(r, a.window, a.expect_total if a.expect_total is not None else st["rows_kept"])
    print(json.dumps(v, indent=2))
    if a.read:
        print(json.dumps(run_reads(r, a.window), indent=2, default=str))
    if not v["ok"]:
        raise SystemExit("ÉCART DÉTECTÉ dans les totaux Redis (voir checks)")
