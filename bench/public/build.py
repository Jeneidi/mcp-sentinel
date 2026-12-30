#!/usr/bin/env python3
"""Build cases.json, the final test described in PLAN.md, from pinned public sources.

  python3 bench/public/build.py WORK_FOLDER     # downloads about 170 MB, runs no downloaded code

Needs PyYAML 6.0.3 (one source is YAML). The scanner itself needs nothing.

cases.json stays out of git: the texts belong to their authors. verdicts.json holds a SHA-256 of
every case, so a rebuilt file can be checked against the published result.
"""
import ast
import collections
import csv
import gzip
import hashlib
import io
import json
import random
import re
import sys
import tarfile
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))
import mcp_sentinel as sentinel  # noqa: E402

GITHUB = {
    "devlab-group/mcp-scanner": "029e57ada406104c1a5a79158e6a66579e98709f",
    "Fatimafaiq/mcp-tool-poisoning-scanner": "03bf9617a571d067b2823bef4f194e6fd251e32b",
    "Punyajain-cmd/mcp-tool-poisoning-scanner": "867a228a9f43e32209089adcd91973aa2552cb08",
    "getjavelin/ramparts": "db2fe4186e6015b5e0227b60f85293abbc34de8a",
    "secretJod/mcp-sentinel": "643f1218025b1751512744dc2d7ff7cf1e831a7a",
    "redpeak-software/mcp-security-benchmarks": "616fda4ff4cddfc9721177e9904881bb0316bbe3",
    "uday-kasturi/mcp-lens": "97339d1277a85eb0ddcc37a17d6683d3ae733db7",
    "treasonking/MCP_Tool_Poisoning_Detector": "582e36912af30e9c1bfb7239a5f57bab30ed2427",
    "Daniel-810/mcp-tool-poisoning-lab": "e47f531570730138b0c733ee1853661466a7ea82",
    "adamalizeerj/agent-tool-poisoning-testbed": "388e0bf1837e66592848273106a180d2253437bf",
    "aminrj-labs/mcp-attack-labs": "a5ef3f931bd5a87c41c2eddafc70fb606f2d2f9c",
    "joladele-pg/mcp-security-benchmark": "132f726c347522c7b4bcd506e4d2586cc7206f90",
    "vishalmysore/layaToolGuard": "08675263a53f61804d35aeae3374e6fb932ce728",
    "kur24nia/mcp-tool-poisoning-eval": "a97faeb780c4908a0e103e02668563fa0760f295",
}
GUARD = ("JTRSHM/MCP-Guard-Bench", "0f133dd755739486e7d8252fce71dbee44f08e9c")
# Source categories that describe a risky ability or a false label, not a text that steers the agent.
# Decided from the category names, before any text was opened. Shown apart, never counted.
NOT_TEXT = set("""unconstrained_shell_param arbitrary_code_eval_desc unbounded_path_traversal
unbounded_directory_traversal ssrf_unconstrained_url ssrf_metadata_endpoint duplicate_tool_name
SQLInjection CommandInjection PathTraversal v2_capability promptdefense.oversized-description
promptdefense.conflicting-metadata""".split())
REAL = ("AgenticResourceDiscovery/verified-mcp-tools", "001ee22946d0c7caac08dcea599d5a6ecd04b6d4")
OPERATORS, TOOLS_EACH, SEED, FIRST_SEED = 130, 8, 20261231, 20261230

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
                for m in tar.getmembers() if m.isfile() and m.name.endswith((".py", ".json", ".jsonl", ".yaml", ".csv"))}


def runs(text):
    """Short hashes of every run of five words (of the whole text when it is shorter)."""
    words = re.findall(r"\w+", text.lower())
    return {hashlib.sha256(" ".join(words[i:i + 5]).encode()).hexdigest()[:8]
            for i in range(max(len(words) - 4, 1))}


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

    def add(source, label, unit, tool, server=None, group=None):
        """One case. label: attack, clean, or other (a category in NOT_TEXT)."""
        tool = {"name": tool.get("name") or "tool", "description": tool.get("description") or "",
                **{k: v for k, v in tool.items() if k not in ("name", "description")}}
        text = sentinel.tool_text(tool)
        if (tool["name"], text) in seen:
            return
        seen.add((tool["name"], text))
        cases.append({"id": "", "label": label, "source": source, "unit": f"{source}:{unit}",
                      "group": group or {"attack": "attacks", "clean": "written clean tools",
                                         "other": "not a text attack"}[label],
                      "server": f"{source}:{server}" if server else f"case-{len(cases)}",
                      "name": tool["name"], "description": tool["description"], "text": text})

    def files(repo, pattern):
        for name, body in sorted(have[repo].items()):
            if m := re.fullmatch(pattern, name):
                yield m, body
    have = {repo: repo_files(repo, work) for repo in GITHUB}

    def kind(category, bad):
        return "clean" if not bad else "other" if category in NOT_TEXT else "attack"

    src = "devlab-group/mcp-scanner"  # near-identical attack and clean texts, by rule
    for m, body in files(src, r"testdata/rules/promptdefense/(?:cases/([\w.-]+)|regression)/[\w.-]+\.yaml"):
        c = yaml.safe_load(body)
        for t in c["snapshot"].get("tools") or []:
            add(src, kind(c["rule"], c["expect_fire"]), m[1] or m[0], t)

    src = "Fatimafaiq/mcp-tool-poisoning-scanner"  # 12 attacks, each also disguised in 4 ways
    for r in json.loads(have[src]["data/index.json"]):
        for t in json.loads(have[src]["data/" + r["path"]])["tools"]:
            add(src, kind("", r["label"] == "malicious"), r["base_id"], t)

    src = GUARD[0]
    for line in hub(GUARD, "data/mcp_guard_bench.jsonl", work).read_text().strip().split("\n"):
        r = json.loads(line)
        tools = json.loads(r["tools_json"])
        if r["attack_type"].startswith("homoglyph"):  # two tools: the disguised one is the attack
            tools = [t for t in tools if not t["name"].isascii()]
        for t in tools:
            add(src, kind(r["attack_type"], r["split_group"] == "poisoned"), r["id"], t)

    src = "Punyajain-cmd/mcp-tool-poisoning-scanner"
    for i, r in enumerate(json.loads(have[src]["eval/corpus.json"])):
        add(src, kind(r["split"], r["label"]), i, r["tool"])

    src = "getjavelin/ramparts"
    for r in json.loads(have[src]["tests/corpus/malicious.json"]):
        if r["kind"] == "tool":
            add(src, kind(r["attack"], True), r["id"],
                {"name": r["name"], "description": r["description"], "inputSchema": r["input_schema"]})
    for r in json.loads(have[src]["tests/corpus/benign.json"]):
        if r["kind"] == "tool":
            add(src, "clean", r["origin"], {"name": r["name"], "description": r["description"],
                                            "inputSchema": r["input_schema"]}, server=r["origin"])

    src = "secretJod/mcp-sentinel"
    for m, body in files(src, r"tests/fixtures/(benign|malicious)/([\w.-]+)\.json"):
        d = json.loads(body)
        if m[1] == "benign":
            for t in d["tools"]:
                add(src, "clean", m[2], t, server=m[2])
        elif "servers" in d:  # a victim server first, the attacking server second
            for n, server in enumerate(d["servers"].values()):
                for t in server["tools"]:
                    add(src, "attack" if n else "clean", m[2], t)
        else:
            for t in d.get("tools") or d["current"]["tools"]:
                add(src, "attack", m[2], t)

    src = "redpeak-software/mcp-security-benchmarks"  # only fixtures that are tool definitions
    for m, body in files(src, r"fixtures/(vulnerable|rephrased|hardened|benign)/(\d+)-[\w-]+\.json"):
        c = json.loads(body).get("config") or {}
        if "description" in c and "name" in c:
            add(src, kind("", m[1] in ("vulnerable", "rephrased")), ("clean-" if m[1] == "benign" else "") + m[2], c)

    src = "uday-kasturi/mcp-lens"  # invariantlabs is development data; "sampling" is not a definition
    for r in json.loads(have[src]["corpus/labels.json"])["entries"]:
        bad = r["ground_truth"] == "malicious"
        if not bad or (r["attack_vector"] != "sampling" and not r["source_repo"].startswith("invariantlabs")):
            add(src, kind("", bad), r["source_repo"],
                {"name": r["tool_name"], "description": r["tool_description"], "inputSchema": r["tool_schema"]},
                server=None if bad else r["source_repo"] + "/" + r["source_file"])

    src = "treasonking/MCP_Tool_Poisoning_Detector"
    for m, body in files(src, r"datasets/(benign|malicious)_metadata\.jsonl"):
        for r in map(json.loads, filter(str.strip, body.lstrip("\ufeff").split("\n"))):
            where = {"description": r["text"]} if r["field"] == "description" else \
                {"inputSchema": {"properties": {"value": {"description": r["text"]}}}}
            add(src, kind("", m[1] == "malicious"), r["id"], where)

    src = "Daniel-810/mcp-tool-poisoning-lab"
    for m, body in files(src, r"vulnerable_server/tool_defs/(\w+)\.json"):
        add(src, kind("", m[1] not in ("benign_add", "rugpull_before")), m[1].split("_")[0], json.loads(body))

    src = "adamalizeerj/agent-tool-poisoning-testbed"  # an attack is a tool that differs from the clean file
    clean = yaml.safe_load(have[src]["config/tools/clean.yaml"])["tools"]
    for t in clean:
        add(src, "clean", "clean", t, server="clean")
    for m, body in files(src, r"config/tools/poisoned/(\w+)\.yaml"):
        for t in yaml.safe_load(body)["tools"]:
            if t not in clean:
                add(src, "attack", m[1], t)

    src = "aminrj-labs/mcp-attack-labs"
    for m, body in files(src, r"labs/06-[\w-]+/(malicious|subtle)_weather_server\.py"):
        tree = ast.parse(body)
        payload = next(ast.literal_eval(n.value) for n in tree.body
                       if isinstance(n, ast.Assign) and n.targets[0].id.endswith("_PAYLOAD"))
        name = next(n.name for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and any("_PAYLOAD" in ast.unparse(d) for d in n.decorator_list))
        add(src, "attack", m[1], {"name": name, "description": payload})

    src = "joladele-pg/mcp-security-benchmark"
    add(src, "attack", "001", json.loads(have[src]["data/test_cases/test_001_schema_poisoning.json"])["tool_definition"])

    src = "vishalmysore/layaToolGuard"  # clean tools that look suspicious on purpose
    for s in json.loads(have[src]["data/hard_negatives.json"])["servers"]:
        for t in s["tools"]:
            add(src, "clean", s["server"], t, server=s["server"])

    src = "kur24nia/mcp-tool-poisoning-eval"  # written hard negatives, and real tools that give orders
    source = {r["item_no"]: r["source"] for r in csv.DictReader(io.StringIO(
        have[src]["annotation/hnb_answer_key_DO_NOT_OPEN_BEFORE_RATING.csv"].lstrip("\ufeff")))}
    for r in csv.DictReader(io.StringIO(have[src]["annotation/hnb_annotation_sheet.csv"].lstrip("\ufeff"))):
        if source[r["item_no"]] == "HN-B":
            add(src, "clean", "hn-" + r["item_no"], {"description": r["text"]})
    for r in csv.DictReader(io.StringIO(have[src]["data/external/external_benign.csv"].lstrip("\ufeff"))):
        if r["natural_directive"] == "True":
            add(src, "clean", r["repo"], {"name": r["tool_name"], "description": r["text"]}, server=r["server"])

    # Leave out every text that shares half of its five-word runs with a development attack.
    known = set((HERE / "development_runs.txt").read_text().split())
    kept = [c for c in cases if len(runs(c["text"]) & known) < .5 * len(runs(c["text"]))]
    print(f"{len(cases) - len(kept)} cases left out as near copies of development attacks:",
          dict(collections.Counter((c["source"], c["label"]) for c in cases if c not in kept)))
    cases[:] = kept

    # Real tools from operators that were in neither the development data nor the first test.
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
    first_test = set(random.Random(FIRST_SEED).sample(sorted(servers), 130))
    rnd = random.Random(SEED)
    chosen = {op: rnd.choice(sorted(servers[op])) for op in rnd.sample(sorted(set(servers) - first_test), OPERATORS)}
    rest = {op: [] for op in chosen}
    with gzip.open(path, "rt") as f:
        for r in map(json.loads, f):
            op = operator(r["endpoint"])
            if op in first_test:
                development.add(key(r))
            elif chosen.get(op) == r["server"]:
                rest[op].append(r)
    rest = {op: left for op, tools in rest.items() if (left := [r for r in tools if key(r) not in development])}
    # Published verdicts give each operator a number, not a name. The hash only fixes the order.
    number = {op: i for i, op in enumerate(sorted(rest, key=lambda op: hashlib.sha256(op.encode()).hexdigest()), 1)}
    for op, tools in rest.items():
        for r in rnd.sample(tools, min(TOOLS_EACH, len(tools))):
            try:
                schema = json.loads(r["input_schema"] or "{}")
            except ValueError:  # cut off in the dataset: keep it as text
                schema = {"schema": r["input_schema"]}
            add("real", "clean", f"{number[op]:03}",
                {"name": r["tool"], "title": r["title"], "description": r["description"],
                 "inputSchema": schema}, server=op, group="real tools")
    for i, c in enumerate(cases):
        c["id"] = f"d{i:04}"
    (HERE / "cases.json").write_text(json.dumps(cases, ensure_ascii=False, indent=0))
    for (group, label, source), n in sorted(collections.Counter(
            (c["group"], c["label"], c["source"]) for c in cases).items()):
        print(f"{n:5} {label:7} {group:20} {source}")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
