#!/usr/bin/env python3
"""Run the free rules over every public tool in the real-tools dataset and print the counts.

  python3 bench/public/census.py WORK_FOLDER           # the same folder as build.py, no model calls
  python3 bench/public/census.py WORK_FOLDER --judge   # then read each alarm as --judge does, about $1.90

It names no project. SENTINEL_BENCH_CACHE keeps the model answers, as in score.py.
"""
import collections
import gzip
import hashlib
import json
import os
import sys
from pathlib import Path

import score
from build import REAL, hub, operator, sentinel


def main(work, judge):
    tools, seen, alarms, publishers, rules = 0, set(), [], set(), collections.Counter()
    with gzip.open(hub(REAL, "tools.jsonl.gz", work), "rt") as f:
        for r in map(json.loads, f):
            tools += 1
            try:
                schema = json.loads(r["input_schema"] or "{}")
            except ValueError:  # cut off in the dataset: keep it as text
                schema = {"schema": r["input_schema"]}
            text = sentinel.tool_text({"description": r["description"] or "", "title": r["title"], "inputSchema": schema})
            key = hashlib.sha256((r["tool"] + "\0" + text).encode()).digest()
            if key in seen:
                continue
            seen.add(key)
            hits = {x.detector for x in sentinel.run_tool_detectors([("s", r["tool"], text, "m")])
                    if x.severity in ("HIGH", "CRITICAL")}
            if hits:
                alarms.append((operator(r["endpoint"]), r["tool"], text, "m"))
                publishers.add(operator(r["endpoint"]))
                rules.update(hits)
    print(f"{tools:,} tools, {len(seen):,} different texts, {len(alarms)} raise an alarm, "
          f"{len(publishers)} publishers, by rule {dict(rules)}")
    if judge:
        left, cost = score.judge(alarms, score.cached_ask(Path(os.environ.get("SENTINEL_BENCH_CACHE", ".bench-cache")), 5))
        print(f"after reading each alarm with --judge: {len(left)} left, listed cost ${cost:.2f}")


if __name__ == "__main__":
    main(Path(sys.argv[1]), "--judge" in sys.argv)
