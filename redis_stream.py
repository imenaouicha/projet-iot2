
"""
Rejeu des flux IoT-23 avec Redis Streams.

Commandes :
    python redis_stream.py run --source mongo --expect-total 8828626
    python redis_stream.py run --source mongo --expect-total 8828626 --speed 3600
    python redis_stream.py verify
    python redis_stream.py reset

Le producteur et le consommateur fonctionnent simultanément.
Les messages traités sont acquittés puis supprimés du Stream.
Les compteurs permettent de vérifier le volume réellement traité.
"""

import argparse
import threading
import time
import traceback
import os

import redis

from common import REDIS_HOST, REDIS_PORT, add_source_args, iter_chunks

STREAM = "iot:flows"
GROUP = "detectors"
LIVE_W = 10
ALERT_THRESHOLD = int(os.getenv("ALERT_THRESHOLD", "100"))

PRODUCED_KEY = "iot:streams:produced"
CONSUMED_KEY = "iot:streams:consumed"

BATCH_SIZE = 500
CONSUMER_NAME = "consumer-1"


def client():
    return redis.Redis(
        host=REDIS_HOST,
        port=REDIS_PORT,
        decode_responses=True
    )


def reset(r):
    """Réinitialise les données du traitement Streams."""
    keys = list(r.scan_iter(match="iot:live:*"))
    keys += list(r.scan_iter(match="iot:streams:*"))
    keys += list(r.scan_iter(match="iot:flows"))

    if keys:
        r.delete(*keys)

    r.delete(
        "iot:alerts",
        "iot:live:total",
        "iot:live:label:Malicious",
        "iot:live:label:Benign",
        "iot:live:label:Unknown"
    )

    print("Données Redis Streams réinitialisées.")


def process_messages(r, messages):
    """Traite, acquitte et supprime un lot de messages."""
    if not messages:
        return 0

    pipe = r.pipeline(transaction=False)
    ids = []
    detections = set()

    for message_id, fields in messages:
        ids.append(message_id)

        if "ts" not in fields or "src" not in fields:
            continue

        try:
            timestamp = float(fields["ts"])
            source = fields["src"]
            label = fields.get("label", "Unknown")
            window = int(timestamp // LIVE_W * LIVE_W)

            key = f"iot:live:{LIVE_W}s:{window}:src"

            pipe.zincrby(key, 1, source)
            pipe.expire(key, 86400)
            pipe.incr("iot:live:total")
            pipe.incr(f"iot:live:label:{label}")

            detections.add((source, window))

        except (ValueError, TypeError):
            continue

    # Enregistrer les compteurs avant l'acquittement.
    pipe.execute()

    # Vérifier les seuils d'alerte.
    if detections:
        ordered = list(detections)
        check = r.pipeline(transaction=False)

        for source, window in ordered:
            key = f"iot:live:{LIVE_W}s:{window}:src"
            check.zscore(key, source)

        scores = check.execute()

        alert_pipe = r.pipeline(transaction=False)

        for (source, window), score in zip(ordered, scores):
            if (score or 0) >= ALERT_THRESHOLD:
                alert_pipe.sadd("iot:alerts", source)

        alert_pipe.execute()

    # Acquitter puis supprimer les messages traités.
    ack_pipe = r.pipeline(transaction=False)
    ack_pipe.xack(STREAM, GROUP, *ids)
    ack_pipe.xdel(STREAM, *ids)
    ack_pipe.incrby(CONSUMED_KEY, len(ids))
    ack_pipe.execute()

    return len(ids)


def produce_thread(r, chunks, speed, done, errors):
    """Produit les événements depuis MongoDB ou les CSV."""
    produced = 0
    previous_ts = None
    start = time.perf_counter()

    try:
        for df in chunks:
            df = df.sort_values("ts")

            pipe = r.pipeline(transaction=False)
            pending = 0

            for row in df.itertuples():
                if speed > 0 and previous_ts is not None:
                    gap = (float(row.ts) - float(previous_ts)) / speed

                    if gap > 0:
                        time.sleep(min(gap, 1.0))

                fields = {
                    "ts": row.ts,
                    "src": row.src_ip,
                    "dst": row.dst_ip,
                    "dport": row.dst_port,
                    "proto": row.proto,
                    "bytes": row.orig_bytes + row.resp_bytes,
                    "label": row.label
                }

                pipe.xadd(STREAM, fields)
                pending += 1
                produced += 1
                previous_ts = row.ts

                if pending >= BATCH_SIZE:
                    pipe.incrby(PRODUCED_KEY, pending)
                    pipe.execute()
                    pending = 0

            if pending:
                pipe.incrby(PRODUCED_KEY, pending)
                pipe.execute()

        duration = time.perf_counter() - start

        print(
            "PRODUCTEUR TERMINÉ :",
            {
                "events": produced,
                "seconds": round(duration, 2),
                "events_per_s": round(produced / duration, 2)
                if duration else 0
            }
        )

    except Exception:
        errors.append(traceback.format_exc())

    finally:
        done.set()


def verify(r):
    """Vérifie les compteurs et les messages encore présents."""
    produced = int(r.get(PRODUCED_KEY) or 0)
    consumed = int(r.get(CONSUMED_KEY) or 0)

    try:
        pending_info = r.xpending(STREAM, GROUP)
        pending = int(pending_info.get("pending", 0))
    except redis.ResponseError:
        pending = 0

    remaining = r.xlen(STREAM)

    ok = (
        produced == consumed
        and pending == 0
        and remaining == 0
    )

    return {
        "produced": produced,
        "consumed": consumed,
        "pending": pending,
        "remaining_in_stream": remaining,
        "ok": ok
    }


def run(r, chunks, speed=0.0, expected_total=None):
    """Lance le producteur et le consommateur simultanément."""

    reset(r)

    try:
        r.xgroup_create(
            STREAM,
            GROUP,
            id="0",
            mkstream=True
        )
    except redis.ResponseError as exc:
        if "BUSYGROUP" not in str(exc):
            raise

    done = threading.Event()
    errors = []

    producer = threading.Thread(
        target=produce_thread,
        args=(r, chunks, speed, done, errors),
        daemon=True
    )

    print("Démarrage du rejeu historique IoT-23...")
    print("Producteur et consommateur simultanés.")

    start = time.perf_counter()
    producer.start()

    last_activity = time.perf_counter()

    try:
        while True:
            response = r.xreadgroup(
                GROUP,
                CONSUMER_NAME,
                {STREAM: ">"},
                count=BATCH_SIZE,
                block=1000
            )

            if response:
                for _, messages in response:
                    process_messages(r, messages)

                last_activity = time.perf_counter()

            elif done.is_set():
                if time.perf_counter() - last_activity >= 2:
                    break

        producer.join()

        if errors:
            raise RuntimeError(
                "Erreur du producteur :\n" + "\n".join(errors)
            )

        duration = time.perf_counter() - start

        result = verify(r)

        result["expected_total"] = expected_total

        if expected_total is not None:
            result["expected_match"] = (
                result["produced"] == expected_total
                and result["consumed"] == expected_total
            )
            result["ok"] = result["ok"] and result["expected_match"]

        result["seconds"] = round(duration, 2)
        result["events_per_s"] = round(
            result["consumed"] / duration, 2
        ) if duration else 0

        print("\n========== RÉSULTAT FINAL ==========")
        print(result)
        print("====================================")

        return result

    except Exception:
        print("Erreur pendant le traitement.")
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)

    parser.add_argument(
        "action",
        choices=["run", "produce", "consume", "reset", "verify"]
    )

    add_source_args(parser)

    parser.add_argument(
        "--speed",
        type=float,
        default=0.0
    )

    args = parser.parse_args()
    r = client()

    if args.action == "reset":
        reset(r)

    elif args.action == "run":
        print("Simulation de rejeu de données historiques.")

        run(
            r,
            iter_chunks(args.source, args.path, args.limit),
            speed=args.speed,
            expected_total=args.expect_total
        )

    elif args.action == "verify":
        print("VÉRIFICATION :", verify(r))

    elif args.action in ("produce", "consume"):
        parser.error(
            "Utiliser la commande run pour exécuter "
            "producteur et consommateur simultanément."
        )


if __name__ == "__main__":
    main()
