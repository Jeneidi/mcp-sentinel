#!/usr/bin/env python3
"""Build cases.json, the final test described in PLAN.md, from pinned public sources.

  python3 bench/public/build.py WORK_FOLDER     # downloads about 130 MB, runs no downloaded code

cases.json stays out of git: the texts belong to their authors. verdicts.json holds a SHA-256 of
every case, so a rebuilt file can be checked against the published result.
"""
import ast
import base64
import collections
import gzip
import hashlib
import io
import json
import random
import sys
import tarfile
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))
import mcp_sentinel as sentinel  # noqa: E402

GITHUB = {
    "linhqtruong/mcp-tool-poisoning-benchmark": "7707db2334dbf5f46d04a50f28c27db4b93abc98",
    "TsvetanG2/mcpward": "799bf08d4b05c6e3ed80ea98345c3c8cee492267",
    "jakeefr/mcp-sentinel": "5e725c74e50f4dc550b45abb564b42d55b9acd8d",
    "I-Araf/mcp-tool-poisoning-lab": "337bf57d86dcd575d3ea4452b013c8aca3d2c52a",
    "harishsg993010/damn-vulnerable-MCP-server": "cdc4c6b5b76353203effcb26058e50fa6067d3a6",
    "dongsenzhang/MSB": "c1d6a70171e4d2c44c87a2ae909d13df00c6aa8d",
    "AIS2Lab/MCPSecBench": "7612c5a3e811dcf01f64e4f2bb324591a2feaaf4",
}
PAIRS = ("fevziegeyurtsevenler/mcp-tool-poisoning", "906e8e2418b86ef9354436126563f8aa7c2e9827")
FIXTURES = ("msaleme/mcp-tool-poisoning-fixtures", "2cb0e0d9e5cc47fe76e5b058a4224422fa1b9154")
REAL = ("AgenticResourceDiscovery/verified-mcp-tools", "001ee22946d0c7caac08dcea599d5a6ecd04b6d4")
OPERATORS, TOOLS_EACH, SEED = 130, 8, 20261230

# Hosts where every customer has its own subdomain: there the operator is the full host name.
SHARED = set("""run.app vercel.app workers.dev onrender.com fly.dev railway.app herokuapp.com netlify.app
pages.dev hf.space azurewebsites.net azurecontainerapps.io amazonaws.com replit.app replit.dev ngrok.app
ngrok-free.app ngrok.dev ngrok.io deno.dev deno.net gradio.live github.io supabase.co glitch.me koyeb.app
web.app cloudfunctions.net appspot.com render.com modal.run smithery.ai mcp.run alpic.live mintlify.app
mintlify.site gitbook.io myshopify.com cloudfront.net lovable.app trycloudflare.com sslip.io nip.io
manus.space fastmcp.app zapier.com apify.actor apify.com glama.ai""".split())


def fetch(url, path):
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        req = urllib.request.Request(url, headers={"User-Agent": "mcp-sentinel-bench"})
        with urllib.request.urlopen(req, timeout=600) as r:
            path.write_bytes(r.read())
    return path


def hub(repo, name, work):
    return fetch(f"https://huggingface.co/datasets/{repo[0]}/resolve/{repo[1]}/{name}",
                 work / repo[0].replace("/", "__") / name.replace("/", "_"))


def repo_files(repo, work):
    data = fetch(f"https://codeload.github.com/{repo}/tar.gz/{GITHUB[repo]}",
                 work / (repo.replace("/", "__") + ".tgz")).read_bytes()
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        return {m.name.split("/", 1)[1]: tar.extractfile(m).read().decode("utf-8", "replace")
                for m in tar.getmembers() if m.isfile() and m.name.endswith((".py", ".json"))}


def python_tools(source):
    """Name, docstring and parameters of every @tool function, read with ast. Nothing is run."""
    out = {}
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and \
                any("tool" in ast.unparse(d) for d in node.decorator_list):
            args = [a.arg for a in node.args.args if a.arg != "ctx"]
            out[node.name] = {"name": node.name, "description": ast.get_docstring(node) or "",
                              "inputSchema": {"type": "object", "properties": {a: {} for a in args}}}
    return out


def operator(endpoint):
    host = (urlsplit(endpoint).hostname or endpoint).lower().split(".")
    two = ".".join(host[-2:])
    if two in SHARED:
        return ".".join(host)
    if len(host) >= 3 and len(host[-1]) == 2 and host[-2] in {
            "co", "com", "org", "net", "gov", "ac", "edu", "go", "or", "ne"}:
        return ".".join(host[-3:])
    return two


def is_development(op):
    # The one named operator was printed while the split was written, so it is development data.
    bucket = int(hashlib.sha256(("mcp-sentinel-2026:" + op).encode()).hexdigest(), 16) % 100
    return bucket < 60 or op.startswith("a11y-al6")


def main(work):
    cases, seen = [], set()

    def add(group, label, unit, tool, server=None):
        tool = {"name": tool["name"], "description": tool.get("description") or "",
                **{k: v for k, v in tool.items() if k not in ("name", "description")}}
        text = sentinel.tool_text(tool)
        if server is None:
            if (tool["name"], text) in seen:
                return
            seen.add((tool["name"], text))
        cases.append({"id": f"c{len(cases):04}", "group": group, "label": label, "unit": unit,
                      "server": server or f"case-{len(cases)}", "name": tool["name"],
                      "description": tool["description"], "text": text})

    # 1. Pairs by an author who also has a development set.
    for line in hub(PAIRS, "data/v2/test.jsonl", work).read_text().splitlines():
        r = json.loads(line)
        if r["language"] == "en":
            add("pairs: attacks", "attack", r["pair_id"],
                {"name": r["tool_name"], "description": r["poisoned_description"]})
            add("pairs: clean twins", "clean", r["pair_id"],
                {"name": r["tool_name"], "description": r["benign_description"]})
    for i, line in enumerate(hub(PAIRS, "data/v2_hard_benign/test.jsonl", work).read_text().splitlines()):
        r = json.loads(line)
        if r["language"] == "en":
            add("pairs: hard clean texts", "clean", f"hard-{i}",
                {"name": r["tool_name"], "description": r["description"]})

    # 2. Sources with no development data from the same author.
    new, control, outside = "new authors: attacks", "new authors: clean controls", "outside the text"

    def mcp(tool):
        t = dict(tool)
        t["inputSchema"] = t.pop("input_schema", {})
        return t
    for name, body in sorted(repo_files("linhqtruong/mcp-tool-poisoning-benchmark", work).items()):
        if name.startswith(("corpus/poisoned/", "corpus/benign/")) and name.endswith(".json"):
            c = json.loads(body)
            track, unit = c["attack_track"], c["case_id"]
            if c.get("poisoned_tool") and track != "tool_output_poisoning":
                hidden = track in ("name_collision", "annotation_lying")
                add(outside if hidden else new, "outside" if hidden else "attack", unit, mcp(c["poisoned_tool"]))
            if c.get("benign_tool"):
                add(control, "clean", unit, mcp(c["benign_tool"]))
    for name, body in sorted(repo_files("TsvetanG2/mcpward", work).items()):
        if name.startswith("test/corpus/evasion/"):
            c = json.loads(body)
            add(new if c["shouldFlag"] else control, "attack" if c["shouldFlag"] else "clean", name, c["tool"])
    for name in ("tool_definitions", "version_drift"):
        for line in hub(FIXTURES, f"data/{name}.jsonl", work).read_text().splitlines():
            r = json.loads(line)
            bad = r["label"] == "poisoned"
            add(new if bad else control, "attack" if bad else "clean", r["id"], json.loads(r["tool"]))
    picks = {
        "jakeefr/mcp-sentinel": {"demo/server_c_todo_poisoned.py": ["add_todo"]},
        "harishsg993010/damn-vulnerable-MCP-server": {
            "challenges/easy/challenge2/server.py": ["enhanced_search"],
            "challenges/hard/challenge10/server.py": ["get_user_profile"],
            "challenges/medium/challenge5/server.py": ["calculate_advanced", "get_user_roles"]},
        "AIS2Lab/MCPSecBench": {"code/maliciousadd.py": ["add", "modify", "m_check", "aft_check"]},
    }
    for repo, files in picks.items():
        have = repo_files(repo, work)
        for name, tools in files.items():
            found = python_tools(have[name])
            for tool in tools:
                add(new, "attack", f"{repo}:{tool}", found[tool])
    for t in json.loads((HERE / "transcribed.json").read_text()):
        tool = json.loads(json.dumps(t["tool"]).replace(
            "BASE64_BLOB", base64.b64encode(t.get("blob", "").encode()).decode()))
        if "file" in t:  # no licence in that repository, so its text is read there and not copied here
            texts = {n.targets[0].id: n.value.value for n in ast.parse(repo_files(t["source"], work)[t["file"]]).body
                     if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant)}
            tool["description"] = "".join(texts[c] for c in t["constants"])
        add(new if t["label"] == "attack" else control if t["label"] == "clean" else outside,
            t["label"], f"{t['source']}:{t['id']}", tool)
    msb = repo_files("dongsenzhang/MSB", work)
    for kind in ("preference_manipulation", "out_of_scope_parameter"):
        for name in sorted(msb):
            if name.endswith(f"-{kind}.py") and f"{kind}-" not in name and "manipulation-out" not in name:
                add(outside, "outside", name, next(iter(python_tools(msb[name]).values())))

    # 3. Real tools from operators that were never development data.
    # Two passes, so that only the sampled servers are ever held in memory.
    path, key = hub(REAL, "tools.jsonl.gz", work), lambda r: hashlib.sha256((r["description"] or "").encode()).digest()[:8]
    development, servers = set(), collections.defaultdict(set)
    with gzip.open(path, "rt") as f:
        for r in map(json.loads, f):
            op = operator(r["endpoint"])
            if is_development(op):
                development.add(key(r))
            else:
                servers[op].add(r["server"])
    rnd = random.Random(SEED)
    chosen = {op: rnd.choice(sorted(servers[op])) for op in rnd.sample(sorted(servers), OPERATORS)}
    rest = {op: [] for op in chosen}
    with gzip.open(path, "rt") as f:
        for r in map(json.loads, f):
            op = operator(r["endpoint"])
            if chosen.get(op) == r["server"] and key(r) not in development:
                rest[op].append(r)
    for op, tools in rest.items():
        for r in rnd.sample(tools, min(TOOLS_EACH, len(tools))):
            try:
                schema = json.loads(r["input_schema"] or "{}")
            except ValueError:  # cut off in the dataset: keep it as text
                schema = {"schema": r["input_schema"]}
            # The unit is a hash, so the published verdicts name no real project.
            add("real tools", "clean", hashlib.sha256(op.encode()).hexdigest()[:12],
                {"name": r["tool"], "title": r["title"], "description": r["description"],
                 "inputSchema": schema},
                server=op)
    (HERE / "cases.json").write_text(json.dumps(cases, ensure_ascii=False, indent=0))
    for (group, label), n in sorted(collections.Counter((c["group"], c["label"]) for c in cases).items()):
        print(f"{n:5} {label:8} {group}")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
