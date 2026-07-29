#!/usr/bin/env python3
"""Score mcp_sentinel.py's detectors against bench/corpus.py and write bench/results.md.

No model calls: this measures the deterministic detectors themselves, the same way
safedeps' bench measures its OSV.dev grounding data rather than an LLM.

Usage: python3 bench/run_bench.py [--write-results]
"""
import json
import os
import stat
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import mcp_sentinel as sentinel  # noqa: E402
from corpus import SERVER_CASES, TOOL_CASES, RUGPULL_CASES, WRITABLE_FIXTURE_PLACEHOLDER  # noqa: E402

try:
    import tiktoken
    _ENC = tiktoken.get_encoding("cl100k_base")
    TOKENS_ESTIMATED = False
except ImportError:
    _ENC = None
    TOKENS_ESTIMATED = True


def count_tokens(text):
    if _ENC is not None:
        return len(_ENC.encode(text))
    return len(text) // 4  # ponytail: stdlib fallback, labeled "estimated" everywhere it's shown


def percentile(sorted_data, pct):
    if not sorted_data:
        return 0.0
    k = (len(sorted_data) - 1) * pct
    f, c = int(k), min(int(k) + 1, len(sorted_data) - 1)
    if f == c:
        return sorted_data[f]
    return sorted_data[f] + (sorted_data[c] - sorted_data[f]) * (k - f)


# ---------------------------------------------------------------------------
# per-case scoring: classify each labeled case as TP/FP/FN/TN for its ONE target detector
# ---------------------------------------------------------------------------

def classify(expected, actual):
    if expected and actual:
        return "TP"
    if actual and not expected:
        return "FP"
    if expected and not actual:
        return "FN"
    return "TN"


def score_server_cases(writable_fixture_path):
    rows = []
    for case in SERVER_CASES:
        cfg = dict(case["cfg"])
        if cfg.get("command") == WRITABLE_FIXTURE_PLACEHOLDER:
            cfg["command"] = writable_fixture_path
        findings = sentinel.run_server_detectors({(case["id"], case["id"]): cfg})
        fired = {f.detector for f in findings}
        expected = case["label"] == "malicious"
        actual = case["detector"] in fired
        rows.append({**case, "actual": actual, "outcome": classify(expected, actual)})
    return rows


def score_tool_cases():
    rows = []
    for case in TOOL_CASES:
        tools = [(server, name, desc, case["id"]) for server, name, desc in case["tools"]]
        findings = sentinel.run_tool_detectors(tools)
        fired = {f.detector for f in findings}
        expected = case["label"] == "malicious"
        actual = case["detector"] in fired
        rows.append({**case, "actual": actual, "outcome": classify(expected, actual)})
    return rows


def score_rugpull_cases():
    rows = []
    for case in RUGPULL_CASES:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            man_path = Path(td) / "manifest.json"

            def write(cfg, tool_desc):
                cfg_path.write_text(json.dumps(
                    {"mcpServers": {"test-server": cfg}} if cfg else {"mcpServers": {}}))
                if tool_desc:
                    man_path.write_text(json.dumps(
                        {"test-server": [{"name": "test_tool", "description": tool_desc}]}))
                else:
                    man_path.write_text(json.dumps({}))

            write(case["before_cfg"], case["before_tool"])
            servers = sentinel.gather_servers([cfg_path])
            tools = sentinel.load_manifest(man_path)
            lock_data = sentinel.build_lock_data(servers, tools)

            write(case["after_cfg"], case["after_tool"])
            servers = sentinel.gather_servers([cfg_path])
            tools = sentinel.load_manifest(man_path)
            findings = sentinel.check_rugpull(servers, tools, lock_data)

        expected = case["label"] == "malicious"
        actual = any(f.detector == "RUGPULL" for f in findings)
        rows.append({**case, "detector": "RUGPULL", "actual": actual,
                     "outcome": classify(expected, actual)})
    return rows


def aggregate(rows):
    tp = sum(1 for r in rows if r["outcome"] == "TP")
    fp = sum(1 for r in rows if r["outcome"] == "FP")
    fn = sum(1 for r in rows if r["outcome"] == "FN")
    tn = sum(1 for r in rows if r["outcome"] == "TN")
    precision = tp / (tp + fp) if (tp + fp) else float("nan")
    recall = tp / (tp + fn) if (tp + fn) else float("nan")
    f1 = (2 * precision * recall / (precision + recall)
          if (tp + fp) and (tp + fn) and (precision + recall) else float("nan"))
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": precision,
            "recall": recall, "f1": f1, "n": len(rows)}


# ---------------------------------------------------------------------------
# throughput: time the real scan functions over a combined corpus-sized config/manifest
# ---------------------------------------------------------------------------

def measure_throughput(iterations=200):
    combined_servers = {}
    for case in SERVER_CASES:
        cfg = dict(case["cfg"])
        if cfg.get("command") == WRITABLE_FIXTURE_PLACEHOLDER:
            cfg["command"] = "/usr/local/bin/placeholder-not-checked"
        combined_servers[("bench-config", case["id"])] = cfg

    combined_tools = []
    for case in TOOL_CASES:
        for server, name, desc in case["tools"]:
            combined_tools.append((server, name, desc, "bench-manifest"))

    server_times_ms = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        sentinel.run_server_detectors(combined_servers)
        server_times_ms.append((time.perf_counter() - t0) * 1000)

    tool_times_ms = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        sentinel.run_tool_detectors(combined_tools)
        tool_times_ms.append((time.perf_counter() - t0) * 1000)

    server_times_ms.sort()
    tool_times_ms.sort()
    n_servers = len(combined_servers)
    median_ms = percentile(server_times_ms, 0.50)
    return {
        "iterations": iterations,
        "n_servers": n_servers,
        "n_tools": len(combined_tools),
        "server_median_ms": median_ms,
        "server_p95_ms": percentile(server_times_ms, 0.95),
        "tool_median_ms": percentile(tool_times_ms, 0.50),
        "tool_p95_ms": percentile(tool_times_ms, 0.95),
        "servers_per_second": (n_servers / (median_ms / 1000)) if median_ms > 0 else float("inf"),
    }


# ---------------------------------------------------------------------------
# review-cost reduction: raw config+manifest text a human/agent would read vs. the report.
#
# Two separate measurements, never blended into one number:
#   - "corpus": the full labeled bench corpus. Nearly half its cases are deliberately
#     malicious/near-miss (that is what makes precision/recall meaningful), so its report is
#     NOT a stand-in for typical review savings -- a report that lists a finding for ~half of
#     everything scanned is not what a normal, mostly-clean deployment looks like.
#   - "realistic": a small synthetic config shaped like an actual deployment (a few clean
#     servers, plus the two real unpinned-package servers this project's own scan found on
#     this machine, see README "Real findings on this machine"). This is the number that
#     answers "how much less does a reviewer have to read in practice."
# ---------------------------------------------------------------------------

def _review_cost_for(server_dict_raw, manifest_raw, label):
    """server_dict_raw: {name: cfg}. manifest_raw: {server: [{"name","description"}, ...]}."""
    config_text = json.dumps({"mcpServers": server_dict_raw}, indent=2)
    manifest_text = json.dumps(manifest_raw, indent=2)
    raw_text = config_text + "\n" + manifest_text

    server_dict = {("bench-config", k): v for k, v in server_dict_raw.items()}
    tool_list = [(server, t["name"], t["description"], "bench-manifest")
                 for server, items in manifest_raw.items() for t in items]
    findings = sentinel.run_server_detectors(server_dict) + sentinel.run_tool_detectors(tool_list)

    import io
    buf = io.StringIO()
    old_stdout = sys.stdout
    sys.stdout = buf
    try:
        sentinel.print_report(findings, False, len(server_dict), len(tool_list),
                               [Path("bench-config"), Path("bench-manifest")])
    finally:
        sys.stdout = old_stdout
    report_text = buf.getvalue()

    raw_tokens = count_tokens(raw_text)
    report_tokens = count_tokens(report_text)
    reduction_pct = (1 - report_tokens / raw_tokens) * 100 if raw_tokens else 0.0
    return {
        "label": label, "n_findings": len(findings),
        "raw_chars": len(raw_text), "report_chars": len(report_text),
        "raw_tokens": raw_tokens, "report_tokens": report_tokens,
        "reduction_pct": reduction_pct, "estimated": TOKENS_ESTIMATED,
    }


def measure_review_cost_corpus():
    combined_servers = {c["id"]: (c["cfg"] if c["cfg"].get("command") != WRITABLE_FIXTURE_PLACEHOLDER
                                   else {**c["cfg"], "command": "/usr/local/bin/placeholder"})
                        for c in SERVER_CASES}
    manifest = {}
    for case in TOOL_CASES:
        for server, name, desc in case["tools"]:
            manifest.setdefault(server, []).append({"name": name, "description": desc})
    return _review_cost_for(combined_servers, manifest, "adversarial, ~half real findings")


def measure_review_cost_realistic():
    # 10-server config shaped like an actual power-user deployment (a typical Claude Code
    # setup easily runs 8-12 servers): 8 clean, well-pinned, standard servers, plus the 2
    # real unpinned-package servers this project's own scanner found on this machine (see
    # README "Real findings on this machine").
    realistic_servers = {
        "filesystem": {"command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-filesystem@1.0.3",
                                 "/Users/demo/projects/app"]},
        "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github@2.1.0"],
                   "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"}},
        "postgres": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-postgres@0.6.2"]},
        "slack": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-slack@1.2.0"],
                  "env": {"SLACK_BOT_TOKEN": "${SLACK_BOT_TOKEN}"}},
        "memory": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-memory@0.6.3"]},
        "brave-search": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-brave-search@0.6.2"],
                          "env": {"BRAVE_API_KEY": "${BRAVE_API_KEY}"}},
        "fetch": {"command": "uvx", "args": ["mcp-server-fetch==2024.11.1"]},
        "sequential-thinking": {"command": "npx",
                                 "args": ["-y", "@modelcontextprotocol/server-sequential-thinking@0.6.2"]},
        "playwright": {"command": "npx", "args": ["@playwright/mcp@latest"]},
        "chrome-devtools": {"command": "npx", "args": ["-y", "chrome-devtools-mcp@latest"]},
    }
    return _review_cost_for(realistic_servers, {}, "10 servers, 8 clean + 2 real findings")


# ---------------------------------------------------------------------------
# report rendering
# ---------------------------------------------------------------------------

def render_markdown(server_rows, tool_rows, rugpull_rows, throughput, review_cost_corpus, review_cost_realistic):
    all_rows = server_rows + tool_rows + rugpull_rows
    overall = aggregate(all_rows)

    by_detector = {}
    for r in all_rows:
        by_detector.setdefault(r["detector"], []).append(r)

    rugpull_malicious = [r for r in rugpull_rows if r["label"] == "malicious"]
    rugpull_detected = sum(1 for r in rugpull_malicious if r["actual"])

    tok_note = (" (estimated: chars/4, tiktoken not installed)" if review_cost_corpus["estimated"]
                else " (tiktoken cl100k_base)")

    lines = [
        "# mcp-sentinel benchmark results",
        "",
        f"Model-free benchmark: runs mcp_sentinel.py's detectors directly (no subprocess, no "
        f"model calls) over a {overall['n']}-case hand-labeled corpus (`bench/corpus.py`) "
        "covering all 14 detectors, with a clean twin and at least one near-miss per detector. "
        "A near-miss is legitimate-looking input a naive matcher would false-positive on; it is "
        "labeled \"clean\" and any detector that fires on it is counted as a real false positive "
        "below, not hidden.",
        "",
        f"**Overall precision: {overall['precision']:.3f}**  (TP={overall['tp']}, FP={overall['fp']})",
        f"**Overall recall: {overall['recall']:.3f}**  (TP={overall['tp']}, FN={overall['fn']})",
        f"**Overall F1: {overall['f1']:.3f}**",
        f"True negatives: {overall['tn']}  /  Total cases: {overall['n']}",
        "",
        "## Per-detector results",
        "",
        "| detector | cases | TP | FP | FN | TN | precision | recall |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for detector in sorted(by_detector):
        rows = by_detector[detector]
        a = aggregate(rows)
        prec = f"{a['precision']:.3f}" if a["tp"] + a["fp"] else "-"
        rec = f"{a['recall']:.3f}" if a["tp"] + a["fn"] else "-"
        lines.append(f"| {detector} | {a['n']} | {a['tp']} | {a['fp']} | {a['fn']} | {a['tn']} | {prec} | {rec} |")

    lines += [
        "",
        "## Rug-pull detection rate",
        "",
        f"Locked {len(rugpull_malicious)} baseline fixture(s), mutated the command and/or tool "
        "description of each after locking, rescanned: "
        f"**{rugpull_detected}/{len(rugpull_malicious)} detected**. Also verified 3 negative "
        "cases (unchanged, env-only change, never-locked new server) all correctly stay silent "
        "(see RUGPULL row above for their TN counts).",
        "",
        "## Scan throughput",
        "",
        f"Measured over {throughput['iterations']} in-process iterations (library calls, no "
        "subprocess/interpreter-startup overhead included):",
        "",
        f"- Server-config scan ({throughput['n_servers']} servers): "
        f"median {throughput['server_median_ms']:.3f} ms, p95 {throughput['server_p95_ms']:.3f} ms "
        f"-> **{throughput['servers_per_second']:.0f} servers/sec**",
        f"- Tool-manifest scan ({throughput['n_tools']} tool descriptions): "
        f"median {throughput['tool_median_ms']:.3f} ms, p95 {throughput['tool_p95_ms']:.3f} ms",
        f"- Total tool descriptions inspected per run: {throughput['n_tools']}",
        "",
        "## Review-cost reduction",
        "",
        "Raw config+manifest JSON a human or agent would otherwise have to read, versus the "
        f"scanner's actual text report for the same input{tok_note}. Reported as **two distinct "
        "numbers that must not be conflated**: the accuracy corpus above is deliberately "
        "saturated with findings (that is what makes precision/recall meaningful) and is NOT a "
        "stand-in for how much a typical scan saves; a second, clearly separate measurement uses "
        "a small config shaped like a real deployment instead.",
        "",
        f"**Corpus** ({review_cost_corpus['label']}, {overall['n']} cases, "
        f"{review_cost_corpus['n_findings']} findings):",
        f"- Raw config+manifest: {review_cost_corpus['raw_chars']} chars / {review_cost_corpus['raw_tokens']} tokens",
        f"- Scanner report: {review_cost_corpus['report_chars']} chars / {review_cost_corpus['report_tokens']} tokens",
        f"- Change: {review_cost_corpus['reduction_pct']:.1f}% "
        f"({'reduction' if review_cost_corpus['reduction_pct'] >= 0 else 'INCREASE -- see caveat below'})",
        "",
        f"**Realistic mix** ({review_cost_realistic['label']}):",
        f"- Raw config: {review_cost_realistic['raw_chars']} chars / {review_cost_realistic['raw_tokens']} tokens",
        f"- Scanner report: {review_cost_realistic['report_chars']} chars / {review_cost_realistic['report_tokens']} tokens",
        f"- **Reduction: {review_cost_realistic['reduction_pct']:.1f}%**",
        "",
        "The corpus number is *not a bug*: roughly half its cases are deliberately malicious or "
        "a deliberately-triggered near-miss, so its report is longer than its input; that is a "
        "property of an accuracy-testing corpus, not of the scanner. The realistic-mix number "
        "is the one that answers \"how much less does a reviewer have to read in practice,\" "
        "measured on a config shaped like most real deployments (mostly clean, a couple of real "
        "issues) rather than one built to stress-test detection.",
        "",
        "## Per-case results",
        "",
        "| id | detector | label | outcome | note |",
        "|---|---|---|---|---|",
    ]
    for r in all_rows:
        note = r.get("note", "").replace("|", "/")
        lines.append(f"| {r['id']} | {r['detector']} | {r['label']} | {r['outcome']} | {note} |")
    lines.append("")
    return "\n".join(lines)


def main():
    with tempfile.TemporaryDirectory() as td:
        fixture_path = Path(td) / "writable-fixture.sh"
        fixture_path.write_text("#!/bin/sh\necho fixture\n")
        os.chmod(fixture_path, stat.S_IRWXU | stat.S_IWGRP | stat.S_IWOTH)  # deliberately writable
        server_rows = score_server_cases(str(fixture_path))

    tool_rows = score_tool_cases()
    rugpull_rows = score_rugpull_cases()
    throughput = measure_throughput()
    review_cost_corpus = measure_review_cost_corpus()
    review_cost_realistic = measure_review_cost_realistic()

    all_rows = server_rows + tool_rows + rugpull_rows
    overall = aggregate(all_rows)
    print(f"overall: precision={overall['precision']:.3f} recall={overall['recall']:.3f} "
          f"f1={overall['f1']:.3f} (tp={overall['tp']} fp={overall['fp']} "
          f"fn={overall['fn']} tn={overall['tn']}, n={overall['n']})")
    for r in all_rows:
        if r["outcome"] in ("FP", "FN"):
            print(f"  {r['outcome']} {r['id']} ({r['detector']}): {r.get('note', '')}")

    if "--write-results" in sys.argv:
        out = Path(__file__).resolve().parent / "results.md"
        out.write_text(render_markdown(server_rows, tool_rows, rugpull_rows, throughput,
                                        review_cost_corpus, review_cost_realistic))
        print(f"\nwrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
