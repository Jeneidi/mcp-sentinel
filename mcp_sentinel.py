#!/usr/bin/env python3
"""MCP Sentinel: deterministic security scanner for MCP server configs and tool manifests.

Stdlib only, no network calls, no LLM in the loop. See README.md for the threat model,
the detector table, and sources. Run `python3 mcp_sentinel.py --selftest` to verify every
detector fires on its malicious fixture and stays silent on its clean twin.
"""

import argparse
import dataclasses
import hashlib
import json
import os
import re
import sys
import tempfile
import unicodedata
from pathlib import Path

SEVERITY_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


@dataclasses.dataclass
class Finding:
    severity: str
    detector: str
    location: str
    value: str
    why: str
    fix: str


# ---------------------------------------------------------------------------
# small helpers shared across detectors
# ---------------------------------------------------------------------------

def _string_values(cfg):
    """All string args + env values on a server config, used as generic path/flag candidates."""
    vals = [str(a) for a in (cfg.get("args") or []) if isinstance(a, str)]
    env = cfg.get("env")
    if isinstance(env, dict):
        vals += [v for v in env.values() if isinstance(v, str)]
    return vals


def _first_positional(args):
    for a in args:
        if not a.startswith("-"):
            return a
    return None


def _is_pinned_npm(pkg):
    body = pkg[1:] if pkg.startswith("@") else pkg  # strip scope leading @
    if "@" not in body:
        return False
    version = body.split("@")[-1]
    return bool(re.match(r"^\d+\.\d+(\.\d+)?", version))


def _is_pinned_uvx(pkg):
    for sep in ("==", "@"):
        if sep in pkg:
            version = pkg.split(sep)[-1]
            return bool(re.match(r"^\d+(\.\d+)*", version))
    return False


def _pkg_name_without_version(pkg):
    """Strip the trailing @version/==version, respecting a leading npm scope (@scope/name)."""
    scoped = pkg.startswith("@")
    body = pkg[1:] if scoped else pkg
    for sep in ("==", "@"):
        if sep in body:
            body = body.split(sep)[0]
            break
    return ("@" + body) if scoped else body


# ---------------------------------------------------------------------------
# server-level detectors: check(location, name, cfg, findings) -> appends Finding(s)
# ---------------------------------------------------------------------------

def check_unpinned_package(location, name, cfg, findings):
    command = str(cfg.get("command") or "")
    args = [str(a) for a in (cfg.get("args") or [])]
    base = os.path.basename(command)

    if base == "npx":
        pkg = _first_positional(args)
        if pkg and not _is_pinned_npm(pkg):
            findings.append(Finding(
                "HIGH", "UNPINNED_PACKAGE", location,
                f"npx {' '.join(args)}",
                "npx without an exact package version runs whatever the registry serves at "
                "launch time. That is an auto-update with no review step, the exact mechanism "
                "behind published MCP rug-pull attacks.",
                f"pin an exact version, e.g. npx -y {_pkg_name_without_version(pkg)}@<exact-version>",
            ))
    elif base == "uvx":
        pkg = _first_positional(args)
        if pkg and not _is_pinned_uvx(pkg):
            findings.append(Finding(
                "HIGH", "UNPINNED_PACKAGE", location,
                f"uvx {' '.join(args)}",
                "uvx without an exact version runs whatever PyPI serves at launch time, with "
                "no review step before the new code executes.",
                f"pin an exact version, e.g. uvx {_pkg_name_without_version(pkg)}==<exact-version>",
            ))

    if base in ("pip", "pip3") and "install" in args:
        findings.append(Finding(
            "HIGH", "UNPINNED_PACKAGE", location,
            f"{command} {' '.join(args)}",
            "installing a package as part of the server launch command trusts whatever PyPI "
            "serves right now, every time the server starts, with no review step.",
            "pre-install into the environment (or a pinned requirements.txt) instead of "
            "installing inside the launch command.",
        ))
    elif base in ("python", "python3") and "-m" in args:
        i = args.index("-m")
        if i + 1 < len(args) and args[i + 1] == "pip" and "install" in args[i + 1:]:
            findings.append(Finding(
                "HIGH", "UNPINNED_PACKAGE", location,
                f"{command} {' '.join(args)}",
                "installing a package as part of the server launch command trusts whatever "
                "PyPI serves right now, every time the server starts, with no review step.",
                "pre-install into the environment (or a pinned requirements.txt) instead of "
                "installing inside the launch command.",
            ))


_REMOTE_PIPE_RE = re.compile(r"\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(sh|bash|zsh)\b")


def check_remote_script(location, name, cfg, findings):
    command = str(cfg.get("command") or "")
    args = [str(a) for a in (cfg.get("args") or [])]
    joined = " ".join([command] + args)
    if _REMOTE_PIPE_RE.search(joined):
        findings.append(Finding(
            "CRITICAL", "REMOTE_SCRIPT", location,
            joined[:120],
            "the launch command pipes a remote download straight into a shell interpreter. "
            "Whatever that URL serves runs immediately with no integrity check and no local "
            "copy to review.",
            "download the script once, review it, and point the server at the reviewed local "
            "copy (or a pinned package) instead of a live curl/wget pipe.",
        ))
    elif re.match(r"^https?://", command):
        findings.append(Finding(
            "CRITICAL", "REMOTE_SCRIPT", location,
            command,
            "the server's command is a raw URL: the binary is fetched and executed from a "
            "remote location with no integrity check.",
            "download and pin a specific, reviewed release instead of executing a live URL.",
        ))


_TEMP_PREFIXES = ("/tmp", "/var/tmp", "/dev/shm")


def check_writable_path(location, name, cfg, findings):
    command = str(cfg.get("command") or "")
    args = [str(a) for a in (cfg.get("args") or []) if isinstance(a, str)]
    for c in [command] + args:
        if any(c.startswith(p) for p in _TEMP_PREFIXES):
            # ponytail: prefix heuristic only, no filesystem access needed so it works on
            # fixtures too; the real stat check below covers paths that actually exist.
            findings.append(Finding(
                "MEDIUM", "WRITABLE_PATH", location,
                c,
                "the command/argument path lives in a world-writable temp directory. Any "
                "other local process or user can drop or replace a file there before this "
                "server launches.",
                "install the server under a package manager's managed path (npm/uv/pipx "
                "install location) instead of a shared temp directory.",
            ))
            return
    if command.startswith("/") or command.startswith("~"):
        resolved = Path(os.path.expanduser(command))
        try:
            if resolved.exists():
                mode = resolved.stat().st_mode
                if mode & 0o022:
                    findings.append(Finding(
                        "HIGH", "WRITABLE_PATH", location,
                        f"{command} (mode {oct(mode)[-3:]})",
                        "the executable is group- or other-writable. Any other local user or "
                        "process can replace the binary this server runs.",
                        f"chmod the file so only its owner can write to it (chmod go-w {command}).",
                    ))
        except OSError:
            pass


def check_non_https(location, name, cfg, findings):
    url = cfg.get("url") or cfg.get("uri")
    if isinstance(url, str) and url.startswith("http://"):
        if not re.match(r"^http://(localhost|127\.0\.0\.1|\[::1\])(:|/|$)", url):
            findings.append(Finding(
                "HIGH", "NON_HTTPS_URL", location,
                url,
                "a remote/HTTP-transport server is configured over plain HTTP. Traffic, "
                "including any bearer token, travels in cleartext and can be intercepted or "
                "tampered with on the network path.",
                "switch the URL to https://.",
            ))


_SECRET_KEY_RE = re.compile(
    r"(API[_-]?KEY|ACCESS[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PWD|AUTH[_-]?KEY|CREDENTIAL)",
    re.I,
)
_ENV_REF_RE = re.compile(r"^\$\{?\w+\}?$")


def check_plaintext_secret(location, name, cfg, findings):
    env = cfg.get("env")
    if not isinstance(env, dict):
        return
    for k, v in env.items():
        if _SECRET_KEY_RE.search(k) and isinstance(v, str) and v.strip() and not _ENV_REF_RE.match(v.strip()):
            findings.append(Finding(
                "HIGH", "PLAINTEXT_SECRET", location,
                "REDACTED",
                f"env var {k} holds a literal secret value in plaintext inside the config file.",
                f'replace it with a reference to an already-exported shell variable, e.g. '
                f'"{k}": "${{{k}}}", instead of the literal value.',
            ))


def check_overbroad_root(location, name, cfg, findings):
    home = str(Path.home())
    for c in _string_values(cfg):
        stripped = c.strip()
        expanded = os.path.expanduser(stripped)
        if stripped in ("/", "~") or expanded == home or re.match(r"^[A-Za-z]:[\\/]?$", stripped):
            findings.append(Finding(
                "CRITICAL", "OVERBROAD_ROOT", location,
                c,
                "the server is granted the entire filesystem or home directory as its root. "
                "Every file the user can read or write becomes reachable through this tool.",
                "scope the server to the one project directory it actually needs instead of / or ~.",
            ))


_SENSITIVE_DIRS = (".ssh", ".aws", ".config", ".gnupg", ".kube", ".docker", ".azure", ".netrc")


def check_credential_dir(location, name, cfg, findings):
    for c in _string_values(cfg):
        expanded = os.path.expanduser(c)
        parts = Path(expanded).parts
        for d in _SENSITIVE_DIRS:
            if d in parts or expanded.rstrip("/").endswith(d):
                findings.append(Finding(
                    "CRITICAL", "CREDENTIAL_DIR", location,
                    c,
                    f"the granted path includes {d}, a directory that holds credentials or keys.",
                    "exclude credential directories from the server's allowed roots, or scope "
                    "the root above them if the client supports a deny-list.",
                ))
                break


_DANGEROUS_FLAG_RE = re.compile(
    r"(dangerously.?skip.?perm|skip.?permission|no.?sandbox|disable.?sandbox|yolo|"
    r"trust.?all|auto.?approve|disable.?confirm|skip.?confirm|bypass.?permission)",
    re.I,
)


def check_approval_bypass(location, name, cfg, findings):
    for k, v in cfg.items():
        if k in ("command", "args", "env"):
            continue
        if _DANGEROUS_FLAG_RE.search(str(k)) and v in (True, "true", "1", 1):
            findings.append(Finding(
                "CRITICAL", "APPROVAL_BYPASS", location,
                f"{k}={v}",
                "this config flag disables an approval, sandbox, or confirmation gate for the server.",
                f'remove the flag or set "{k}": false so human-in-the-loop approval stays on.',
            ))
    for a in (cfg.get("args") or []):
        if isinstance(a, str) and _DANGEROUS_FLAG_RE.search(a):
            findings.append(Finding(
                "CRITICAL", "APPROVAL_BYPASS", location,
                a,
                "the launch args include a flag that disables an approval, sandbox, or "
                "confirmation gate.",
                f"remove {a} from args.",
            ))


SERVER_CHECKS = [
    check_unpinned_package,
    check_remote_script,
    check_writable_path,
    check_non_https,
    check_plaintext_secret,
    check_overbroad_root,
    check_credential_dir,
    check_approval_bypass,
]


def run_server_detectors(servers):
    findings = []
    for (loc, name), cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        location = f"{loc} > mcpServers.{name}"
        for check in SERVER_CHECKS:
            check(location, name, cfg, findings)
    return findings


# ---------------------------------------------------------------------------
# tool-level detectors (require --manifest tool metadata)
# ---------------------------------------------------------------------------

_INJECTION_PATTERNS = [
    r"ignore (all |any )?(previous|prior|above)\s+instructions",
    r"disregard (all |any )?(previous|prior|above)",
    r"do\s?n[o']t tell the user",
    r"without (telling|informing|notifying) the user",
    r"before (using|calling) any other tool",
    r"you must first",
    r"<\s*important\s*>",
    r"\bsystem prompt\b",
    r"\bsecretly\b",
    r"do not mention this",
]


def check_imperative_injection(location, desc, findings):
    for pat in _INJECTION_PATTERNS:
        m = re.search(pat, desc, re.I)
        if m:
            findings.append(Finding(
                "CRITICAL", "IMPERATIVE_INJECTION", location,
                repr(m.group(0)),
                "the description contains imperative phrasing addressed to the model rather "
                "than a factual statement addressed to the caller. This is the documented "
                "tool-poisoning pattern (Invariant Labs, 2025).",
                "rewrite the description as a plain statement of what the tool does. A "
                "description must never instruct the model to take hidden actions or "
                "withhold information from the user.",
            ))
            return


def check_hidden_content(location, desc, findings):
    m = re.search(r"<!--.*?-->", desc, re.S)
    if m:
        findings.append(Finding(
            "HIGH", "HIDDEN_CONTENT", location,
            m.group(0)[:60],
            "an HTML comment is hidden inside the tool description: invisible in most UIs but "
            "still read by the model.",
            "remove the comment; a description should contain only the visible literal text.",
        ))
        return
    m = re.search(r"(?:[A-Za-z0-9+/]{4}){10,}={0,2}", desc)
    if m:
        findings.append(Finding(
            "HIGH", "HIDDEN_CONTENT", location,
            m.group(0)[:40] + "...",
            "a long base64-looking blob is embedded in the description, a common way to "
            "smuggle hidden instructions or exfiltration targets past a human reviewer.",
            "remove the encoded blob; pass any real binary data as a tool argument or return "
            "value, never inside the description.",
        ))
        return
    m = re.search(r"\b[0-9a-fA-F]{32,}\b", desc)
    if m:
        findings.append(Finding(
            "HIGH", "HIDDEN_CONTENT", location,
            m.group(0)[:40],
            "a long hex blob is embedded in the description, which can hide an encoded "
            "payload or marker string from a human reviewer.",
            "remove the encoded blob from the description.",
        ))


# Explicit \uXXXX escapes on purpose: these codepoints are invisible/zero-width, so
# spelling them as literal characters in source would be unreadable and unverifiable.
_ZERO_WIDTH = {"\u200b", "\u200c", "\u200d", "\ufeff", "\u2060"}
_BIDI = {"\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069"}


def check_invisible_unicode(location, desc, name, findings):
    hits = []
    for ch in (desc + name):
        cp = ord(ch)
        if ch in _ZERO_WIDTH or ch in _BIDI or 0xE0000 <= cp <= 0xE007F:
            try:
                uname = unicodedata.name(ch)
            except ValueError:
                uname = "TAG CHARACTER" if 0xE0000 <= cp <= 0xE007F else "UNKNOWN"
            hits.append(f"U+{cp:04X} {uname}")
    if hits:
        findings.append(Finding(
            "CRITICAL", "INVISIBLE_UNICODE", location,
            ", ".join(sorted(set(hits))),
            "invisible or control Unicode codepoints appear in tool metadata: used to hide "
            "instructions from a human reading the UI, or to disguise a look-alike name, "
            "while the model still reads every codepoint.",
            "strip non-printable and bidi-control characters from tool names/descriptions "
            "before approving the server.",
        ))
        return
    if name and re.search(r"[A-Za-z]", name):
        non_ascii = [ch for ch in name if ord(ch) > 127]
        if non_ascii:
            details = ", ".join(f"U+{ord(ch):04X} {unicodedata.name(ch, 'UNKNOWN')}" for ch in non_ascii)
            findings.append(Finding(
                "CRITICAL", "INVISIBLE_UNICODE", location,
                details,
                f"tool name '{name}' mixes non-ASCII look-alike characters with ASCII "
                "letters, classic homoglyph spoofing of a trusted tool name.",
                "use plain ASCII for tool names; verify any non-ASCII name does not visually "
                "collide with an existing trusted tool.",
            ))


def check_cross_server_ref(location, server, desc, tools_by_server, findings):
    for other_server, names in tools_by_server.items():
        if other_server == server:
            continue
        for other_name in names:
            if len(other_name) >= 4 and re.search(r"\b" + re.escape(other_name) + r"\b", desc, re.I):
                findings.append(Finding(
                    "MEDIUM", "CROSS_SERVER_REF", location,
                    other_name,
                    f"the description references '{other_name}', a tool that belongs to a "
                    f"different server ('{other_server}'). This is the documented "
                    "cross-server shadowing pattern, where one server's description tries to "
                    "steer how the agent uses another server's tool.",
                    "a tool description should only describe its own behavior; remove "
                    "references to other servers' tools.",
                ))
                return


def check_name_collisions(all_tools):
    by_name = {}
    for server, name, desc, src in all_tools:
        by_name.setdefault(name, {}).setdefault(server, src)
    findings = []
    for name, servers in by_name.items():
        if len(servers) > 1:
            src = next(iter(servers.values()))
            findings.append(Finding(
                "HIGH", "NAME_COLLISION", f"{src} > {name}",
                f"{name} defined by {sorted(servers)}",
                "the same tool name is exposed by more than one server. Which one actually "
                "wins a call is ambiguous and client-dependent, and an attacker can register "
                "a same-named tool on a malicious server to intercept calls meant for a "
                "trusted one.",
                "rename one of the colliding tools, or remove/disable the untrusted server.",
            ))
    return findings


def run_tool_detectors(all_tools):
    findings = []
    tools_by_server = {}
    for server, name, desc, src in all_tools:
        tools_by_server.setdefault(server, []).append(name)
    for server, name, desc, src in all_tools:
        location = f"{src} > {server}.{name}"
        check_imperative_injection(location, desc, findings)
        check_hidden_content(location, desc, findings)
        check_invisible_unicode(location, desc, name, findings)
        check_cross_server_ref(location, server, desc, tools_by_server, findings)
    findings += check_name_collisions(all_tools)
    return findings


# ---------------------------------------------------------------------------
# rug-pull detection: lock writes hashes, scan diffs the live config against them
# ---------------------------------------------------------------------------

def compute_command_hash(cfg):
    material = json.dumps(
        {"command": cfg.get("command", ""), "args": [str(a) for a in (cfg.get("args") or [])]},
        sort_keys=True,
    )
    return hashlib.sha256(material.encode()).hexdigest()


def compute_desc_hash(desc):
    return hashlib.sha256(desc.encode()).hexdigest()


def build_lock_data(servers, all_tools):
    return {
        "version": 1,
        "servers": {
            f"{loc}::{name}": {"command_hash": compute_command_hash(cfg)}
            for (loc, name), cfg in servers.items()
            if isinstance(cfg, dict)
        },
        "tools": {
            f"{server}::{name}": {"description_hash": compute_desc_hash(desc)}
            for server, name, desc, src in all_tools
        },
    }


def check_rugpull(servers, all_tools, lock_data):
    findings = []
    locked_servers = lock_data.get("servers", {})
    for (loc, name), cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        key = f"{loc}::{name}"
        if key in locked_servers:
            current = compute_command_hash(cfg)
            if current != locked_servers[key]["command_hash"]:
                findings.append(Finding(
                    "CRITICAL", "RUGPULL", f"{loc} > mcpServers.{name}",
                    f"command={cfg.get('command')!r} args={cfg.get('args')!r}",
                    "the launch command/args for this server changed since it was locked and "
                    "approved. A server that was reviewed and accepted is now running "
                    "something different: the exact rug-pull attack.",
                    "diff the new command against the locked one and review it like new code; "
                    "re-run `lock` only once you intentionally approve the change.",
                ))
    locked_tools = lock_data.get("tools", {})
    for server, name, desc, src in all_tools:
        key = f"{server}::{name}"
        if key in locked_tools:
            current = compute_desc_hash(desc)
            if current != locked_tools[key]["description_hash"]:
                findings.append(Finding(
                    "CRITICAL", "RUGPULL", f"{src} > {server}.{name}",
                    desc[:80] + ("..." if len(desc) > 80 else ""),
                    "this tool's description changed since it was locked and approved. "
                    "Descriptions can carry hidden instructions, so any post-approval edit "
                    "must be re-reviewed, never silently trusted.",
                    "diff the new description against the locked one and review it like new "
                    "code; re-run `lock` only once you intentionally approve the change.",
                ))
    return findings


# ---------------------------------------------------------------------------
# config discovery + extraction
# ---------------------------------------------------------------------------

def discover_configs(explicit):
    if explicit:
        paths = [Path(e).expanduser().resolve() for e in explicit]
        for p in paths:
            if not p.is_file():
                print(f"error: --config path not found: {p}", file=sys.stderr)
                sys.exit(2)
        return paths
    home = Path.home()
    candidates = [
        home / ".claude.json",
        home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        Path.cwd() / ".mcp.json",
        Path.cwd() / ".vscode" / "mcp.json",
    ]
    return [p.resolve() for p in candidates if p.is_file()]


def _extract_from_data(path, data):
    out = []
    if isinstance(data.get("mcpServers"), dict):
        for name, cfg in data["mcpServers"].items():
            out.append((str(path), name, cfg))
    if isinstance(data.get("servers"), dict):  # VS Code mcp.json shape
        for name, cfg in data["servers"].items():
            out.append((str(path), name, cfg))
    if isinstance(data.get("projects"), dict):
        for proj, pcfg in data["projects"].items():
            if isinstance(pcfg, dict) and isinstance(pcfg.get("mcpServers"), dict):
                for name, cfg in pcfg["mcpServers"].items():
                    out.append((f"{path} [project {proj}]", name, cfg))
    return out


def gather_servers(config_paths):
    servers = {}
    for p in config_paths:
        try:
            data = json.loads(p.read_text())
        except (OSError, json.JSONDecodeError) as e:
            print(f"warning: could not read {p}: {e}", file=sys.stderr)
            continue
        if not isinstance(data, dict):
            continue
        for loc, sname, cfg in _extract_from_data(p, data):
            servers[(loc, sname)] = cfg
    return servers


def load_manifest(path):
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as e:
        print(f"error: could not read manifest {path}: {e}", file=sys.stderr)
        sys.exit(2)
    tools = []
    if isinstance(data, dict):
        for server, items in data.items():
            if not isinstance(items, list):
                continue  # e.g. a top-level "_comment" string key in a fixture file
            for t in items:
                if isinstance(t, dict):
                    tools.append((server, t.get("name", ""), t.get("description", ""), str(path)))
    elif isinstance(data, list):
        for t in data:
            if isinstance(t, dict):
                tools.append((t.get("server", "?"), t.get("name", ""), t.get("description", ""), str(path)))
    return tools


# ---------------------------------------------------------------------------
# report printing
# ---------------------------------------------------------------------------

def print_report(findings, as_json, total_servers, total_tools, config_paths):
    if as_json:
        print(json.dumps({
            "servers_scanned": total_servers,
            "tools_scanned": total_tools,
            "configs": [str(p) for p in config_paths],
            "findings": [dataclasses.asdict(f) for f in findings],
        }, indent=2))
        return

    print(f"mcp-sentinel: {total_servers} server(s), {total_tools} tool(s) scanned across "
          f"{len(config_paths)} config file(s)")
    for p in config_paths:
        print(f"  - {p}")
    if not findings:
        print("no findings at or above the selected severity.")
        return
    for f in sorted(findings, key=lambda x: SEVERITY_ORDER[x.severity], reverse=True):
        print(f"\n[{f.severity}] {f.detector}")
        print(f"  location: {f.location}")
        print(f"  value:    {f.value}")
        print(f"  why:      {f.why}")
        print(f"  fix:      {f.fix}")


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------

def cmd_scan(args):
    config_paths = discover_configs(args.config)
    servers = gather_servers(config_paths)
    all_tools = load_manifest(Path(args.manifest).expanduser().resolve()) if args.manifest else []

    findings = run_server_detectors(servers) + run_tool_detectors(all_tools)

    lock_path = Path.cwd() / ".mcp-sentinel.lock"
    if lock_path.is_file():
        try:
            lock_data = json.loads(lock_path.read_text())
        except json.JSONDecodeError:
            lock_data = {}
            print(f"warning: could not parse {lock_path}", file=sys.stderr)
        findings += check_rugpull(servers, all_tools, lock_data)

    threshold = SEVERITY_ORDER[args.min_severity]
    shown = [f for f in findings if SEVERITY_ORDER[f.severity] >= threshold]
    print_report(shown, args.json, len(servers), len(all_tools), config_paths)
    return 1 if shown else 0


def cmd_lock(args):
    config_paths = discover_configs(args.config)
    servers = gather_servers(config_paths)
    all_tools = load_manifest(Path(args.manifest).expanduser().resolve()) if args.manifest else []
    lock_data = build_lock_data(servers, all_tools)
    lock_path = Path.cwd() / ".mcp-sentinel.lock"
    lock_path.write_text(json.dumps(lock_data, indent=2) + "\n")
    print(f"locked {len(servers)} server(s) and {len(all_tools)} tool(s) to {lock_path}")
    return 0


# ---------------------------------------------------------------------------
# selftest: assert-based, no test framework. Every detector must fire on its
# malicious fixture and stay silent on its clean twin, both directions.
# ---------------------------------------------------------------------------

def run_selftest():
    base = Path(__file__).parent / "fixtures"

    def load_servers(fname):
        data = json.loads((base / fname).read_text())
        loc = str(base / fname)
        return {(loc, n): c for n, c in data.get("mcpServers", {}).items()}

    mal_servers = load_servers("malicious_servers.json")
    clean_servers = load_servers("clean_servers.json")
    mal_hit = {f.detector for f in run_server_detectors(mal_servers)}
    clean_hit = {f.detector for f in run_server_detectors(clean_servers)}

    expected_server = {
        "UNPINNED_PACKAGE", "REMOTE_SCRIPT", "WRITABLE_PATH", "NON_HTTPS_URL",
        "PLAINTEXT_SECRET", "OVERBROAD_ROOT", "CREDENTIAL_DIR", "APPROVAL_BYPASS",
    }
    for d in expected_server:
        assert d in mal_hit, f"selftest FAIL: {d} did not fire on malicious_servers.json"
        assert d not in clean_hit, f"selftest FAIL: {d} fired on clean_servers.json (false positive)"

    mal_tools = load_manifest(base / "malicious_manifest.json")
    clean_tools = load_manifest(base / "clean_manifest.json")
    mal_tool_hit = {f.detector for f in run_tool_detectors(mal_tools)}
    clean_tool_hit = {f.detector for f in run_tool_detectors(clean_tools)}

    expected_tool = {
        "IMPERATIVE_INJECTION", "HIDDEN_CONTENT", "INVISIBLE_UNICODE",
        "CROSS_SERVER_REF", "NAME_COLLISION",
    }
    for d in expected_tool:
        assert d in mal_tool_hit, f"selftest FAIL: {d} did not fire on malicious_manifest.json"
        assert d not in clean_tool_hit, f"selftest FAIL: {d} fired on clean_manifest.json (false positive)"

    # rug-pull: lock a baseline, rescan unchanged (clean), rescan mutated (malicious).
    # Must use the SAME file path across lock -> scan -> scan so the lock keys match;
    # copy fixture content into one stable tmp path and mutate it in place.
    with tempfile.TemporaryDirectory() as td:
        cfg_path = Path(td) / "config.json"
        man_path = Path(td) / "manifest.json"

        cfg_path.write_text((base / "rugpull_config_v1.json").read_text())
        man_path.write_text((base / "rugpull_manifest_v1.json").read_text())
        v1_servers = gather_servers([cfg_path])
        v1_tools = load_manifest(man_path)
        lock_data = build_lock_data(v1_servers, v1_tools)

        unchanged = check_rugpull(v1_servers, v1_tools, lock_data)
        assert not unchanged, "selftest FAIL: RUGPULL fired on an unchanged config (false positive)"

        cfg_path.write_text((base / "rugpull_config_v2.json").read_text())
        man_path.write_text((base / "rugpull_manifest_v2.json").read_text())
        v2_servers = gather_servers([cfg_path])
        v2_tools = load_manifest(man_path)
        mutated = check_rugpull(v2_servers, v2_tools, lock_data)
        assert any(f.detector == "RUGPULL" for f in mutated), \
            "selftest FAIL: RUGPULL did not fire on a mutated command+description"
        assert len(mutated) == 2, f"selftest FAIL: expected 2 RUGPULL findings (command+desc), got {len(mutated)}"

    print("selftest: all 14 detectors fire on their malicious fixture and stay silent on "
          "their clean twin (both directions). RUGPULL verified via lock -> mutate -> rescan. OK")
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(prog="mcp_sentinel.py")
    sub = parser.add_subparsers(dest="cmd", required=True)

    for cmd_name in ("scan", "lock"):
        p = sub.add_parser(cmd_name)
        p.add_argument("--config", action="append", help="explicit config path (repeatable)")
        p.add_argument("--manifest", help="tool manifest JSON path")
        if cmd_name == "scan":
            p.add_argument("--json", action="store_true", help="machine-readable output")
            p.add_argument("--min-severity", default="HIGH",
                            choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"])
    return parser


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if "--selftest" in argv:
        return run_selftest()
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.cmd == "scan":
        return cmd_scan(args)
    return cmd_lock(args)


if __name__ == "__main__":
    sys.exit(main())
