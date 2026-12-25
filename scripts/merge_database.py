#!/usr/bin/env python3
"""Merge one proxy database into another without losing history.

    python scripts/merge_database.py --base operator.sqlite --incoming run.sqlite --out merged.sqlite

Used to fold a run's database into the operator lineage. Rules:

* A proxy that exists only in the incoming copy is added.
* A proxy that exists in both keeps the verdict from whichever copy tested it most
  recently - but only when that verdict came from a run that finished. A verdict
  from a cancelled or timed-out run is never adopted; its failure rows are still
  copied so the history is complete.
* Every test_results row from the incoming copy is copied, with run ids remapped
  so provenance survives.
* Nothing is deleted from the base copy.

Proxies are matched on hash_key, which is derived from the address, so the two
copies can use different local ids.
"""
from __future__ import annotations

import argparse
import os
import shutil
import sqlite3
import sys

VERDICT_COLUMNS = [
    "status", "anonymity", "score", "latency_ms_mean", "latency_ms_median",
    "latency_ms_p95", "stability_pct", "throughput_kbps", "samples", "exit_ip",
    "last_tested_at", "next_eligible_at", "consecutive_failures", "last_error_code",
    "browser_usable", "browser_usable_reason",
]


def columns(con: sqlite3.Connection, table: str, schema: str = "main") -> list:
    return [r[1] for r in con.execute("PRAGMA %s.table_info(%s)" % (schema, table))]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True, help="database to keep (the operator copy)")
    ap.add_argument("--incoming", required=True, help="database to fold in (a run copy)")
    ap.add_argument("--out", required=True, help="where to write the merged database")
    args = ap.parse_args()

    for path in (args.base, args.incoming):
        if not os.path.exists(path):
            print("missing database: %s" % path, file=sys.stderr)
            return 2
    if os.path.exists(args.out):
        os.remove(args.out)
    shutil.copy2(args.base, args.out)

    con = sqlite3.connect(args.out)
    con.execute("ATTACH DATABASE ? AS inc", (args.incoming,))
    cur = con.cursor()
    cur.execute("PRAGMA foreign_keys = OFF")

    proxy_cols = [c for c in columns(con, "proxies") if c != "id"]
    shared = [c for c in proxy_cols if c in columns(con, "proxies", "inc")]
    col_list = ", ".join(shared)
    added = cur.execute(
        "INSERT INTO proxies (%s) SELECT %s FROM inc.proxies i "
        "WHERE NOT EXISTS (SELECT 1 FROM proxies p WHERE p.hash_key = i.hash_key)"
        % (col_list, col_list)
    ).rowcount
    print("proxies added from the incoming copy: %d" % added)

    cur.execute("CREATE TEMP TABLE run_map (inc_id INTEGER PRIMARY KEY, base_id INTEGER)")
    run_cols = [c for c in columns(con, "test_runs") if c != "id"]
    for (inc_id,) in cur.execute("SELECT id FROM inc.test_runs ORDER BY id").fetchall():
        values = cur.execute(
            "SELECT %s FROM inc.test_runs WHERE id = ?" % ", ".join(run_cols), (inc_id,)
        ).fetchone()
        cur.execute(
            "INSERT INTO test_runs (%s) VALUES (%s)"
            % (", ".join(run_cols), ", ".join("?" * len(run_cols))),
            values,
        )
        cur.execute("INSERT INTO run_map (inc_id, base_id) VALUES (?, ?)", (inc_id, cur.lastrowid))
    print("runs carried over: %d" % cur.execute("SELECT count(*) FROM run_map").fetchone()[0])

    trusted = [r[0] for r in cur.execute(
        "SELECT id FROM inc.test_runs WHERE complete = 1").fetchall()]
    if trusted:
        marks = ",".join("?" * len(trusted))
        trusted_hashes = {r[0] for r in cur.execute(
            "SELECT DISTINCT p.hash_key FROM inc.proxies p "
            "JOIN inc.test_results t ON t.proxy_id = p.id "
            "WHERE t.run_id IN (%s)" % marks, trusted)}
    else:
        trusted_hashes = set()
    print("proxies with a verdict from a finished run: %d" % len(trusted_hashes))

    adopted = 0
    for hash_key in trusted_hashes:
        inc_row = cur.execute(
            "SELECT %s FROM inc.proxies WHERE hash_key = ?" % ", ".join(VERDICT_COLUMNS),
            (hash_key,),
        ).fetchone()
        base_row = cur.execute(
            "SELECT last_tested_at FROM proxies WHERE hash_key = ?", (hash_key,)).fetchone()
        if inc_row is None or base_row is None:
            continue
        inc_tested = inc_row[VERDICT_COLUMNS.index("last_tested_at")]
        base_tested = base_row[0]
        if inc_tested and (not base_tested or inc_tested > base_tested):
            cur.execute(
                "UPDATE proxies SET %s WHERE hash_key = ?"
                % ", ".join("%s = ?" % c for c in VERDICT_COLUMNS),
                (*inc_row, hash_key),
            )
            adopted += 1
    print("verdicts adopted from the incoming copy: %d" % adopted)

    result_cols = [c for c in columns(con, "test_results")
                   if c not in ("id", "proxy_id", "run_id")]
    inserted = cur.execute(
        "INSERT INTO test_results (proxy_id, run_id, %s) "
        "SELECT p.id, rm.base_id, %s FROM inc.test_results t "
        "JOIN inc.proxies ip ON ip.id = t.proxy_id "
        "JOIN proxies p ON p.hash_key = ip.hash_key "
        "LEFT JOIN run_map rm ON rm.inc_id = t.run_id "
        "WHERE NOT EXISTS (SELECT 1 FROM test_results x "
        "  WHERE x.proxy_id = p.id AND x.kind = t.kind AND x.tested_at = t.tested_at "
        "  AND IFNULL(x.run_id, -1) = IFNULL(rm.base_id, -1))"
        % (", ".join(result_cols), ", ".join("t." + c for c in result_cols))
    ).rowcount
    print("test_results rows carried over: %d" % inserted)

    # Same rule as the pipeline: a dead verdict that came from a run which never
    # finished is not a verdict. Applies to rows added from the incoming copy too.
    bad_runs = [r[0] for r in cur.execute("SELECT id FROM test_runs WHERE complete = 0")]
    cleared = 0
    if bad_runs:
        marks = ",".join("?" * len(bad_runs))
        rows = cur.execute(
            "SELECT p.id FROM proxies p JOIN test_results t ON t.proxy_id = p.id "
            "WHERE p.status = 'dead' AND t.kind = 'connection' AND t.success = 0 "
            "AND t.run_id IN (%s) "
            "AND t.id = (SELECT MAX(id) FROM test_results "
            "            WHERE proxy_id = p.id AND kind = 'connection')" % marks,
            bad_runs,
        ).fetchall()
        cleared = len(rows)
        cur.executemany(
            "UPDATE proxies SET status = 'new', next_eligible_at = NULL, "
            "last_tested_at = NULL WHERE id = ? AND status = 'dead'",
            rows,
        )
    print("dead verdicts cleared because their run never finished: %d" % cleared)

    for table in ("logs",):
        try:
            common = [c for c in columns(con, table) if c in columns(con, table, "inc") and c != "id"]
            n = cur.execute(
                "INSERT INTO %s (%s) SELECT %s FROM inc.%s"
                % (table, ", ".join(common), ", ".join(common), table)
            ).rowcount
            print("%s rows carried over: %d" % (table, n))
        except sqlite3.Error as exc:
            print("%s: skipped (%s)" % (table, exc))

    con.commit()
    con.execute("DETACH DATABASE inc")
    ok = con.execute("PRAGMA quick_check").fetchone()[0]
    proxies = con.execute("SELECT count(*) FROM proxies").fetchone()[0]
    tested = con.execute(
        "SELECT count(*) FROM proxies WHERE last_tested_at IS NOT NULL").fetchone()[0]
    alive = con.execute("SELECT count(*) FROM proxies WHERE status = 'alive'").fetchone()[0]
    dead = con.execute("SELECT count(*) FROM proxies WHERE status = 'dead'").fetchone()[0]
    con.close()
    print("merged: quick_check=%s proxies=%d tested=%d alive=%d dead=%d coverage=%.2f%%"
          % (ok, proxies, tested, alive, dead, tested / proxies * 100 if proxies else 0))
    return 0 if ok == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
