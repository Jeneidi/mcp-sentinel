#!/usr/bin/env python3
"""Score mcp_sentinel.py's detectors against bench/corpus.py and write bench/results.md.

Runs offline using the standard library.

Usage: python3 bench/run_bench.py [--write-results | --check]
"""
import io
import json
import os
import stat
import sys
import tempfile
import time
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import mcp_sentinel as sentinel  # noqa: E402
from corpus import (SERVER_CASES, TOOL_CASES, RUGPULL_CASES, SOURCE_TOOLS,
                    SOURCE_RUGPULLS, WRITABLE_FIXTURE_PLACEHOLDER)


def count_tokens(text):
    return len(text) // 4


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


KEYWORDS = ("@latest", "pip", "curl", "wget", "/tmp/", "http://", "api_key", "token",
            ".ssh", ".aws", "skip-permissions", "autoapprove", "important", "ignore", "<!--")


def baseline_hit(case):
    if "before_cfg" in case:
        return (case["before_cfg"] != case["after_cfg"] or
                case["before_tool"] != case["after_tool"])
    text = json.dumps(case.get("cfg", case.get("tools")), ensure_ascii=False).lower()
    return any(word in text for word in KEYWORDS)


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


def score_tool_cases(cases):
    rows = []
    for case in cases:
        tools = [(server, name, desc, case["id"]) for server, name, desc in case["tools"]]
        findings = sentinel.run_tool_detectors(tools)
        fired = {f.detector for f in findings}
        expected = case["label"] == "malicious"
        actual = case["detector"] in fired
        rows.append({**case, "actual": actual, "outcome": classify(expected, actual)})
    return rows


def score_rugpull_cases(cases):
    rows = []
    for case in cases:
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


def aggregate(rows, field="outcome"):
    tp = sum(1 for r in rows if r[field] == "TP")
    fp = sum(1 for r in rows if r[field] == "FP")
    fn = sum(1 for r in rows if r[field] == "FN")
    tn = sum(1 for r in rows if r[field] == "TN")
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
# Compare input and report lengths on two synthetic inputs, at all severities.
# ---------------------------------------------------------------------------

def _review_cost_for(server_dict_raw, manifest_raw, label):
    """server_dict_raw: {name: cfg}. manifest_raw: {server: [{"name","description"}, ...]}."""
    raw_text = json.dumps({"mcpServers": server_dict_raw}, indent=2)
    if manifest_raw is not None:
        raw_text += "\n" + json.dumps(manifest_raw, indent=2)

    server_dict = {("bench-config", k): v for k, v in server_dict_raw.items()}
    tool_list = [(server, t["name"], t["description"], "bench-manifest")
                 for server, items in (manifest_raw or {}).items() for t in items]
    findings = sentinel.run_server_detectors(server_dict) + sentinel.run_tool_detectors(tool_list)

    buf = io.StringIO()
    with redirect_stdout(buf):
        sentinel.print_report(findings, False, len(server_dict), len(tool_list),
                              [Path("bench-config")], has_manifest=manifest_raw is not None)
    report_text = buf.getvalue()

    raw_tokens = count_tokens(raw_text)
    report_tokens = count_tokens(report_text)
    reduction_pct = (1 - report_tokens / raw_tokens) * 100 if raw_tokens else 0.0
    return {
        "label": label, "n_findings": len(findings),
        "raw_chars": len(raw_text), "report_chars": len(report_text),
        "raw_tokens": raw_tokens, "report_tokens": report_tokens,
        "reduction_pct": reduction_pct,
    }


def measure_review_cost_corpus():
    combined_servers = {c["id"]: (c["cfg"] if c["cfg"].get("command") != WRITABLE_FIXTURE_PLACEHOLDER
                                   else {**c["cfg"], "command": "/usr/local/bin/placeholder"})
                        for c in SERVER_CASES}
    manifest = {}
    for case in TOOL_CASES:
        for server, name, desc in case["tools"]:
            manifest.setdefault(server, []).append({"name": name, "description": desc})
    label = f"{len(SERVER_CASES)} servers, {len(TOOL_CASES)} manifest cases"
    return _review_cost_for(combined_servers, manifest, label)


def measure_review_cost_synthetic():
    servers = {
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
    return _review_cost_for(servers, None, "10 servers, 8 pinned and 2 unpinned")


# ---------------------------------------------------------------------------
# report rendering
# ---------------------------------------------------------------------------

def render_markdown(all_rows, source_rows, throughput, review_cost_corpus, review_cost_synthetic):
    overall = aggregate(all_rows)

    by_detector = {}
    for r in all_rows:
        by_detector.setdefault(r["detector"], []).append(r)

    baseline = aggregate(all_rows, "baseline")
    rugpull = aggregate(by_detector["RUGPULL"])
    lines = [
        "# mcp-sentinel benchmark results",
        "",
        f"The local corpus has {overall['n']} hand-labeled cases for {len(by_detector)} detectors. "
        "Each case scores its target detector at any severity. Some inputs use exact rule phrases. "
        "The rules were tuned on these cases, so this is a regression test and not a measure of accuracy. "
        "The held-out test on public tools is in [README](../README.md#the-test) and `bench/public/`.",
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
        f"Rug pulls detected: {rugpull['tp']}/{rugpull['tp'] + rugpull['fn']}. "
        f"Negative cases without alerts: {rugpull['tn']}/{rugpull['tn'] + rugpull['fp']}.",
        "",
        "## Baseline scanner",
        "",
        "The baseline flags a case if its input contains any of these substrings, ignoring case. "
        "It reads only config or tool data. For lock cases it flags any change, including env changes.",
        "",
        ", ".join(f"`{word}`" for word in KEYWORDS),
        "",
        f"On the same {baseline['n']} cases, precision was {baseline['precision']:.3f}, "
        f"recall {baseline['recall']:.3f} and F1 {baseline['f1']:.3f} "
        f"(TP={baseline['tp']}, FP={baseline['fp']}, FN={baseline['fn']}, TN={baseline['tn']}).",
        "",
        "## Separate scenario checks",
        "",
        "These are local reconstructions from the [README source summaries](../README.md#sources). "
        "The same sources informed the rules. No original payloads or live clients were tested. "
        "These cases do not count toward either score above. TP means detected and FN means missed.",
        "",
        "| Scenario | Target detector | Sentinel | Baseline | Basis |",
        "|---|---|---|---|---|",
        *[f"| {r['id']} | {r['detector']} | {r['outcome']} | {r['baseline']} | {r['note']} |"
          for r in source_rows],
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
        "## Report length",
        "",
        "Token estimates use character count divided by four, rounded down. "
        "The reports include all severities. These examples measure text length only. "
        "Review time and typical deployment savings were not measured.",
        "",
        "The combined input excludes the five lock cases and uses a placeholder for the writable file. "
        "The synthetic mix has no manifest, so its report lists the skipped detectors.",
    ]
    for title, cost in (("Combined input", review_cost_corpus), ("Synthetic mix", review_cost_synthetic)):
        lines += [
            "",
            f"**{title}** ({cost['label']}, {cost['n_findings']} findings)",
            "",
            f"- Input: {cost['raw_chars']} chars / {cost['raw_tokens']} estimated tokens",
            f"- Report: {cost['report_chars']} chars / {cost['report_tokens']} estimated tokens",
            f"- Report length: {abs(cost['reduction_pct']):.1f}% "
            f"{'shorter' if cost['reduction_pct'] >= 0 else 'longer'} by estimated tokens",
        ]
    lines += [
        "",
        "## Per-case results",
        "",
        "| id | detector | label | Sentinel | Baseline | note |",
        "|---|---|---|---|---|---|",
    ]
    for r in all_rows:
        note = r.get("note", "").replace("|", "/")
        lines.append(f"| {r['id']} | {r['detector']} | {r['label']} | {r['outcome']} | {r['baseline']} | {note} |")
    lines.append("")
    return "\n".join(lines)


def main():
    with tempfile.TemporaryDirectory() as td:
        fixture_path = Path(td) / "writable-fixture.sh"
        fixture_path.write_text("#!/bin/sh\necho fixture\n")
        os.chmod(fixture_path, stat.S_IRWXU | stat.S_IWGRP | stat.S_IWOTH)  # deliberately writable
        server_rows = score_server_cases(str(fixture_path))

    all_rows = server_rows + score_tool_cases(TOOL_CASES) + score_rugpull_cases(RUGPULL_CASES)
    source_rows = score_tool_cases(SOURCE_TOOLS) + score_rugpull_cases(SOURCE_RUGPULLS)
    for row in all_rows + source_rows:
        row["baseline"] = classify(row["label"] == "malicious", baseline_hit(row))
    throughput = measure_throughput()
    review_cost_corpus = measure_review_cost_corpus()
    review_cost_synthetic = measure_review_cost_synthetic()

    overall = aggregate(all_rows)
    print(f"overall: precision={overall['precision']:.3f} recall={overall['recall']:.3f} "
          f"f1={overall['f1']:.3f} (tp={overall['tp']} fp={overall['fp']} "
          f"fn={overall['fn']} tn={overall['tn']}, n={overall['n']})")
    baseline = aggregate(all_rows, "baseline")
    print(f"baseline: precision={baseline['precision']:.3f} recall={baseline['recall']:.3f} "
          f"f1={baseline['f1']:.3f}")
    for r in all_rows:
        if r["outcome"] in ("FP", "FN"):
            print(f"  {r['outcome']} {r['id']} ({r['detector']})")

    print("Separate scenarios:", ", ".join(f"{r['id']}={r['outcome']}" for r in source_rows))
    out = Path(__file__).resolve().parent / "results.md"
    report = render_markdown(all_rows, source_rows, throughput, review_cost_corpus, review_cost_synthetic)
    if "--write-results" in sys.argv:
        out.write_text(report)
        print(f"\nwrote {out}")
    elif "--check" in sys.argv:
        def stable_sections(text):
            return text.partition("## Scan throughput")[0], text.partition("## Report length")[2]

        if stable_sections(report) != stable_sections(out.read_text()):
            print("Benchmark results differ from bench/results.md", file=sys.stderr)
            return 1
        print("Saved results match (timings excluded).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
