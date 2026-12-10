"""Benchmarks partie B, en sections INDÉPENDANTES (une erreur n'arrête jamais les autres) :

  mongo          comptage de la collection (contrôle du périmètre)
  counters       Redis compteurs : ingestion (naïf = échantillon seulement, batch = jeu complet), lectures, totaux
  streams        Redis Streams : rejeu (produce) puis consommation (consume) sur un sous-ensemble borné
  neo4j-import   agrégation, import des nœuds, import des relations, vérification des totaux
  neo4j-queries  requêtes Cypher (indépendantes de l'import)

Rien n'est chargé en mémoire d'un bloc : chaque étape relit la source en flux. Le mode naïf n'est jamais lancé
sur le jeu complet. results/summary.json est réécrit après CHAQUE étape (statut, erreur, durée) : il existe
même si le benchmark est interrompu ou si une étape échoue.
Sorties : results/summary.json, results/benchmark.csv, results/benchmark.md
"""
import argparse
import json
import os
import platform
import statistics
import sys
import time

import pandas as pd

import common
import neo4j_import
import neo4j_queries
import redis_counters
import redis_streams

SECTIONS = ["mongo", "counters", "streams", "neo4j-import", "neo4j-queries"]
ALIASES = {"redis": ["counters", "streams"], "neo4j": ["neo4j-import", "neo4j-queries"]}


def expand(names):
    out = set()
    for n in names or []:
        out.update(ALIASES.get(n, [n]))
    return out


ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
common.add_source_args(ap)
ap.add_argument("--repeat", type=int, default=5)
ap.add_argument("--window", type=int, default=60)
ap.add_argument("--only", nargs="+", choices=SECTIONS + list(ALIASES), help="exécuter seulement ces sections")
ap.add_argument("--skip", nargs="*", default=[], choices=SECTIONS + list(ALIASES), help="sections à ignorer")
ap.add_argument("--naive-sample", type=int, default=100_000, help="flux max pour le mode naïf (jamais le jeu complet)")
ap.add_argument("--stream-limit", type=int, default=500_000, help="flux rejoués dans Redis Streams (sous-ensemble)")
ap.add_argument("--range-windows", type=int, default=60, help="fenêtres de la requête top-IP sur plage (ZUNIONSTORE)")
ap.add_argument("--full-union", action="store_true", help="aussi mesurer un ZUNIONSTORE sur TOUTES les fenêtres (lent)")
ap.add_argument("--out", default="results")
a = ap.parse_args()
common.prepare_source(a)
os.makedirs(a.out, exist_ok=True)
SEL = (expand(a.only) if a.only else set(SECTIONS)) - expand(a.skip)

steps = []   # une entrée par étape : section, step, status, time_s, n, rate_per_s, note, error, details
ctx = {}     # valeurs partagées entre étapes (totaux, agrégat...)
t_start = time.strftime("%Y-%m-%dT%H:%M:%S%z")
r = None     # client Redis partagé par counters et streams


def source_iter(limit=None):
    lim = a.limit if limit is None else (min(a.limit, limit) if a.limit else limit)
    return common.iter_chunks(a.source, a.path, lim)


def _ram_gb():
    try:
        with open("/proc/meminfo") as m:
            return round(int(m.readline().split()[1]) / 1024 / 1024, 1)
    except Exception:  # noqa: BLE001
        return None


def section_status(name):
    sts = [s["status"] for s in steps if s["section"] == name]
    if not sts:
        return "not_run"
    if "error" in sts:
        return "error" if all(s in ("error", "skipped") for s in sts) else "partial_error"
    if "mismatch" in sts:
        return "mismatch"
    return "skipped" if all(s == "skipped" for s in sts) else "ok"


def reconciliation():
    """Totaux des bases face au périmètre de la source. Les écarts sont signalés, jamais corrigés."""
    src = ctx.get("source_stats")
    kept = src["rows_kept"] if src else None
    rec = {"scope": {"source": a.source, "path": a.path if a.source == "csv" else None, "limit": a.limit,
                     "expected_total_argument": a.expect_total},
           "source": None if not src else {"rows_in": src["rows_in"], "rows_kept": kept,
                                           "rejected": src["rejected"], "rejected_total": src["rejected_total"],
                                           "labels": src["labels"], "unknown_label_values": src["unknown_label_values"]},
           "mongo_documents": ctx.get("mongo_count")}

    def cmp(got):
        if got is None or kept is None:
            return {"value": got, "match_source": None}
        return {"value": got, "match_source": got == kept, "diff": got - kept}

    rec["redis_counters"] = cmp(ctx.get("redis_total"))
    rec["neo4j"] = cmp(ctx.get("neo4j_flows"))
    rec["redis_streams"] = {"consumed": ctx.get("stream_consumed"), "scope": ctx.get("stream_scope"),
                            "note": "sous-ensemble borné par --stream-limit : à comparer à ce périmètre, pas au total"}
    if a.expect_total is not None:
        rec["expected_total"] = {"expected": a.expect_total, "source_kept": kept,
                                 "redis_counters": ctx.get("redis_total"), "neo4j": ctx.get("neo4j_flows")}
    return rec


def write_outputs(complete):
    df = pd.DataFrame(steps)
    if not df.empty:
        cols = ["section", "step", "status", "time_s", "n", "rate_per_s", "note", "error"]
        df[cols].to_csv(os.path.join(a.out, "benchmark.csv"), index=False)
        with open(os.path.join(a.out, "benchmark.md"), "w", encoding="utf-8") as f:
            f.write(f"# Benchmarks partie B (source={a.source}, flux conservés={ctx.get('kept')})\n\n")
            try:
                f.write(df[cols].to_markdown(index=False))
            except ImportError:
                f.write(df[cols].to_string(index=False))
    summary = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "started_at": t_start, "complete": complete,
        "parameters": {"source": a.source, "path": a.path, "limit": a.limit, "window_s": a.window,
                       "repeat": a.repeat, "sections": sorted(SEL), "naive_sample": a.naive_sample,
                       "stream_limit": a.stream_limit, "range_windows": a.range_windows},
        "machine": {"platform": platform.platform(), "python": platform.python_version(),
                    "cpu_count": os.cpu_count(), "ram_gb": _ram_gb(), "pandas": pd.__version__},
        "sections": {s: {"status": section_status(s) if (s in SEL or s == "source") else "not_selected"}
                     for s in ["source"] + SECTIONS},
        "errors": [{"section": s["section"], "step": s["step"], "error": s["error"]}
                   for s in steps if s["status"] == "error"],
        "mismatches": [{"section": s["section"], "step": s["step"], "error": s["error"]}
                       for s in steps if s["status"] == "mismatch"],
        "reconciliation": reconciliation(),
        "steps": steps,
    }
    with open(os.path.join(a.out, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False, default=str)


def step(section, name, fn, rate=False, note=""):
    """Exécute une étape isolée. fn() peut retourner un dict : n, note, details, time_s, status, error."""
    rec = {"section": section, "step": name, "status": "ok", "time_s": None, "n": None, "rate_per_s": None,
           "note": note, "error": None, "details": None}
    t0 = time.perf_counter()
    result = None
    try:
        result = fn()
    except Exception as e:  # noqa: BLE001
        rec["status"], rec["error"] = "error", f"{type(e).__name__}: {e}"
    rec["time_s"] = round(time.perf_counter() - t0, 4)
    if isinstance(result, dict) and rec["status"] == "ok":
        rec["n"] = result.get("n")
        rec["note"] = result.get("note", note)
        rec["details"] = result.get("details")
        if "time_s" in result:
            rec["time_s"] = round(result["time_s"], 4)
        if result.get("status"):
            rec["status"], rec["error"] = result["status"], result.get("error")
    if rate and rec["n"] and rec["time_s"] and rec["status"] in ("ok", "mismatch"):
        rec["rate_per_s"] = round(rec["n"] / rec["time_s"])
    steps.append(rec)
    print(f"[{section}] {name}: {rec['status']} {rec['time_s']}s"
          + (f" n={rec['n']}" if rec["n"] is not None else "") + (f" - {rec['error']}" if rec["error"] else ""))
    write_outputs(False)
    return rec


def skip(section, name, reason):
    steps.append({"section": section, "step": name, "status": "skipped", "time_s": None, "n": None,
                  "rate_per_s": None, "note": reason, "error": None, "details": None})
    print(f"[{section}] {name}: skipped - {reason}")
    write_outputs(False)


def timed(fn):
    """Répète fn `repeat` fois ; temps = médiane ; n = nombre de lignes retournées (pas un débit)."""
    def _f():
        ts, out = [], None
        for _ in range(a.repeat):
            t0 = time.perf_counter()
            out = fn()
            ts.append(time.perf_counter() - t0)
        return {"n": len(out), "time_s": statistics.median(ts),
                "note": f"médiane de {a.repeat} exécutions ; n = lignes retournées", "details": {"sample": out[:3]}}
    return _f


try:
    # ---------- périmètre de la source (une passe en flux, sans tout charger) ----------
    def scan_source():
        common.reset_stats()
        n = sum(len(c) for c in source_iter())
        st = common.get_stats()
        ctx["source_stats"], ctx["kept"] = st, st["rows_kept"]
        checks = {"lus == conserves + rejetes": st["rows_in"] == st["rows_kept"] + st["rejected_total"],
                  "conserves > 0": st["rows_kept"] > 0,
                  "--expect-total": common.check_expected(st["rows_kept"], a.expect_total)["ok"]}
        bad = [k for k, v in checks.items() if v is False]
        note = (f"{st['rows_in']} lus, {st['rows_kept']} conservés, {st['rejected_total']} rejetés {st['rejected']} ; "
                f"labels {st['labels']}")
        if st["unknown_label_values"]:
            note += f" ; valeurs classées Unknown : {st['unknown_label_values']}"
        return {"n": n, "note": note, "details": {"stats": st, "checks": checks},
                "status": "mismatch" if bad else "ok", "error": f"contrôles en échec : {bad}" if bad else None}

    step("source", "lecture + normalisation (comptage)", scan_source, rate=True)

    if "mongo" in SEL:
        def mongo_step():
            ctx["mongo_count"] = common.mongo_count()
            comparable = a.source == "mongo" and not a.limit and ctx.get("source_stats")
            ok = (ctx["source_stats"]["rows_in"] == ctx["mongo_count"]) if comparable else None
            return {"n": ctx["mongo_count"], "status": "mismatch" if ok is False else "ok",
                    "error": "documents lus != documents de la collection" if ok is False else None,
                    "note": ("documents lus == documents de la collection" if ok else
                             "comparaison non applicable (--limit ou source csv)" if ok is None else "")}
        step("mongo", "estimated_document_count", mongo_step)

    # ---------- connexion Redis (partagée par counters et streams) ----------
    if SEL & {"counters", "streams"}:
        def redis_conn():
            global r
            r = redis_counters.client()
            r.ping()
        conn_section = "counters" if "counters" in SEL else "streams"
        if step(conn_section, "connexion Redis", redis_conn)["status"] != "ok":
            r = None

    # ---------- Redis compteurs ----------
    if "counters" in SEL:
        if r is None:
            skip("counters", "ingestion, lectures, totaux", "Redis indisponible")
        else:
            w = a.window
            n_sample = min(a.limit, a.naive_sample) if a.limit else a.naive_sample
            step("counters", "flush clés compteurs", lambda: {"n": redis_counters.flush(r)})
            naive = step("counters", "ingestion naïve (échantillon)",
                         lambda: {"n": redis_counters.ingest_naive(r, source_iter(n_sample), w),
                                  "note": f"échantillon de {n_sample} flux max ; jamais lancé sur le jeu complet"},
                         rate=True)
            step("counters", "flush clés compteurs", lambda: {"n": redis_counters.flush(r)})
            bs = step("counters", "ingestion batch (même échantillon)",
                      lambda: {"n": redis_counters.ingest_batch(r, source_iter(n_sample), w),
                               "note": f"même échantillon de {n_sample} flux que le mode naïf"}, rate=True)
            if naive["time_s"] and bs["time_s"] and naive["status"] == bs["status"] == "ok":
                bs["note"] += f" ; {naive['time_s'] / bs['time_s']:.1f}x plus rapide que naïf"
            step("counters", "flush clés compteurs", lambda: {"n": redis_counters.flush(r)})

            def full_batch():
                return {"n": redis_counters.ingest_batch(r, source_iter(), w), "note": f"jeu complet, fenêtre {w}s"}
            step("counters", "ingestion batch (jeu complet)", full_batch, rate=True)

            def verify_counters():
                v = redis_counters.verify_totals(r, w, ctx.get("kept"))
                ctx["redis_total"] = v["total_flows"]
                bad = [k for k, ok in v["checks"].items() if ok is False]
                return {"n": v["total_flows"], "details": v, "status": "mismatch" if bad else "ok",
                        "error": f"contrôles en échec : {bad}" if bad else None,
                        "note": f"{v['windows']} fenêtres ; total Redis vs flux conservés de la source"}
            step("counters", "vérification des totaux", verify_counters)

            for name, fn in redis_counters.READS.items():
                step("counters", f"lecture {name}", timed(lambda fn=fn: fn(r, w)))
            ws = redis_counters.windows(r, w)
            if ws:
                nr = min(len(ws), a.range_windows)
                lo, hi = ws[0], ws[nr - 1]
                step("counters", f"lecture top10_src sur {nr} fenêtres (ZUNIONSTORE par groupes)",
                     timed(lambda: redis_counters.top_ips(r, "top_src", w, start=lo, end=hi)))
                if a.full_union:
                    step("counters", f"lecture top10_src ZUNIONSTORE sur les {len(ws)} fenêtres",
                         timed(lambda: redis_counters.top_ips(r, "top_src", w, force_union=True)))

    # ---------- Redis Streams (séparé des compteurs) ----------
    if "streams" in SEL:
        if r is None:
            skip("streams", "rejeu, consommation, vérification", "Redis indisponible")
        else:
            lim = min(a.limit, a.stream_limit) if a.limit else a.stream_limit
            ctx["stream_scope"] = f"{lim} flux max (--stream-limit) ; stream sans troncature (maxlen illimité)"
            step("streams", "reset stream + compteurs live", lambda: redis_streams.reset(r))

            def produce():
                p = redis_streams.produce(r, source_iter(lim), speed=0, maxlen=None)
                return {"n": p["events"], "time_s": p["seconds"], "details": p,
                        "note": "XADD ; simulation de streaming historique (rejeu sans pause)"}
            step("streams", "rejeu XADD", produce, rate=True)

            def consume():
                c = redis_streams.consume(r)
                return {"n": c["total_processed"], "time_s": c["seconds"], "details": c,
                        "note": f"XREADGROUP + XACK + compteurs ; {c['n_alert_sources']} sources en alerte"}
            step("streams", "consommation XREADGROUP/XACK", consume, rate=True)

            def verify_stream():
                v = redis_streams.verify(r)
                ctx["stream_consumed"] = v["consumed"]
                return {"n": v["consumed"], "details": v, "status": "ok" if v["ok"] else "mismatch",
                        "error": None if v["ok"] else (v["explication_ecart"] or f"contrôles : {v['checks']}"),
                        "note": f"produits {v['produced']} / consommés {v['consumed']} / en attente {v['pending']}"}
            step("streams", "vérification produits/consommés", verify_stream)

    # ---------- Neo4j : import (séparé des requêtes) ----------
    if "neo4j-import" in SEL:
        driver = None

        def neo_conn():
            global driver
            driver = neo4j_import.connect()
        if step("neo4j-import", "connexion Neo4j", neo_conn)["status"] != "ok":
            skip("neo4j-import", "agrégation, import, vérification", "Neo4j indisponible")
        else:
            def agg_step():
                common.reset_stats()
                ctx["agg"] = neo4j_import.aggregate(source_iter())
                ctx["agg_stats"] = s = common.get_stats()
                return {"n": s["rows_kept"], "details": {"stats": s},
                        "note": f"{len(ctx['agg'])} relations agrégées ; {s['rejected_total']} flux rejetés "
                                f"{s['rejected']}"}
            if step("neo4j-import", "agrégation pandas (src,dst,port,proto)", agg_step, rate=True)["status"] == "ok":
                step("neo4j-import", "préparation (contrainte, reset)", lambda: neo4j_import.prepare(driver, True))
                step("neo4j-import", "import nœuds Host",
                     lambda: (lambda d: {"n": d["hosts_expected"], "time_s": d["t_hosts_s"]})(
                         neo4j_import.import_hosts(driver, ctx["agg"])), rate=True)
                step("neo4j-import", "import relations COMMUNICATES_WITH",
                     lambda: (lambda d: {"n": d["relations_expected"], "time_s": d["t_relations_s"]})(
                         neo4j_import.import_relations(driver, ctx["agg"])), rate=True)

                def neo_verify():
                    v = neo4j_import.verify(driver, ctx["agg"], True, ctx["agg_stats"], a.expect_total)
                    ctx["neo4j_flows"] = v["in_neo4j"]["flows"]
                    bad = [k for k, ok in v["checks"].items() if ok is False]
                    return {"n": v["in_neo4j"]["flows"], "details": v, "status": "mismatch" if bad else "ok",
                            "error": f"contrôles en échec : {bad}" if bad else None,
                            "note": f"{v['in_neo4j']['hosts']} hôtes, {v['in_neo4j']['relations']} relations"}
                step("neo4j-import", "vérification des totaux", neo_verify)
            else:
                skip("neo4j-import", "import et vérification", "agrégation en échec")
            driver.close()

    # ---------- Neo4j : requêtes ----------
    if "neo4j-queries" in SEL:
        qd = None

        def q_conn():
            global qd
            qd = neo4j_import.connect()
        if step("neo4j-queries", "connexion Neo4j", q_conn)["status"] != "ok":
            skip("neo4j-queries", "requêtes", "Neo4j indisponible")
        else:
            sess = qd.session()
            holder = {}

            def q_diag():
                holder["diag"] = d = neo4j_queries.diagnose(sess)
                src, dst = neo4j_queries.pick_endpoints(sess)
                holder["params"] = {"k": 10, "min_dest": 20, "src": src, "dst": dst}
                return {"details": d, "n": d["relations"],
                        "note": f"src={src} dst={dst} ; relations avec malicious_flows>0 : {d['rels_with_mal']}"}
            if step("neo4j-queries", "diagnostic du graphe", q_diag)["status"] == "ok":
                for name in neo4j_queries.QUERIES:
                    def one(name=name):
                        res = neo4j_queries.run_query(sess, name, holder["params"], a.repeat, holder["diag"])
                        return {"n": res["n_rows"], "time_s": res["median_s"] or 0.0, "status": res["status"],
                                "error": res["error"], "note": res["note"] or res["title"],
                                "details": {"sample": res["sample"], "params": res.get("params_used")}}
                    step("neo4j-queries", f"requête {name}", one)
            else:
                skip("neo4j-queries", "requêtes", "diagnostic en échec")
            sess.close()
            qd.close()
finally:
    write_outputs(True)
    bad = [s for s in steps if s["status"] in ("error", "mismatch")]
    print(f"\nÉcrit : {a.out}/summary.json, benchmark.csv, benchmark.md "
          f"({len(steps)} étapes, {len(bad)} erreur(s)/écart(s))")
    sys.stdout.flush()
