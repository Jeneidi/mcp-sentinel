<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <img src="assets/logo.svg" alt="mcp-sentinel" width="440">
  </picture>
</p>

# mcp-sentinel

**Installing an MCP server hands a third party a channel straight into your model's context. mcp-sentinel audits it before you trust it.**

A deterministic security scanner for MCP (Model Context Protocol) servers: the servers a
machine is configured to run, and the tools those servers expose. Checks for tool poisoning,
hidden prompt injection, rug pulls, tool-name shadowing, unpinned supply-chain risk, secrets in
config, and over-broad permissions.

![Local corpus, 26/26 positives detected in 60 cases](https://img.shields.io/badge/local%20corpus-26%2F26%20positives%20in%2060%20cases-blue)
![rug-pull detection](https://img.shields.io/badge/rug--pull%20detection-2%2F2-brightgreen)
![python](https://img.shields.io/badge/python-stdlib%20only-blue)
![selftest](https://img.shields.io/badge/selftest-14%2F14%20detectors%20verified-brightgreen)
![Claude Code skill](https://img.shields.io/badge/Claude%20Code-skill-8A2BE2)
![license](https://img.shields.io/badge/license-MIT-green)

The scanner flagged **26 of 26 positive cases** and 4 of 34 clean cases in the project's
60-case regression suite. Some examples use the exact phrases in the rules. In four
separate reconstructions, the scanner caught three and missed a plain-language instruction
to include private notes. Neither set is an independent measure of attack detection.
[See the cases and baseline results](bench/results.md).

No API key. No network calls in the scan path. No LLM in the loop. Python 3 standard library
only.

## Why this exists

An MCP server's tool descriptions are read by the model on every turn, and its launch command
runs with the user's privileges. MCP has no built-in integrity guarantee that a tool
description or a launch command stays the same after it is approved, and no built-in signal
when two servers' tools collide by name. Every attack class below has a public writeup or a
CVE (see Sources). This tool turns those writeups into checks that run before, and after, a
server is trusted.

## Threat model

**In scope** (static analysis of config files and, when supplied, tool metadata):

- A malicious or compromised MCP server package that auto-updates to something worse
  (unpinned execution).
- A server launch command that fetches and runs remote code with no review step.
- A server or tool granted more filesystem/credential access than it needs.
- A config flag that silently disables the human approval/sandbox gate a client would
  otherwise show.
- A secret sitting in plaintext where a config file (dotfile or project file) can leak it.
- A tool description written to manipulate the model rather than describe the tool (tool
  poisoning), including hidden markup, encoded blobs, and invisible Unicode.
- A tool description that references another server's tool by name to steer cross-server
  behavior (tool shadowing).
- Two servers exposing the same tool name (collision, ambiguous dispatch).
- A server's command, or a tool's description, changing after it was reviewed and locked
  (rug pull).

**Out of scope** (see Limitations): anything that requires actually running a server
(runtime behavior, OAuth token handling, confused-deputy/SSRF/session-hijacking attacks
against a live client-server exchange), and any injection phrased specifically to evade the
string/Unicode heuristics below.

## How it works

`mcp_sentinel.py` reads config files at fixed, well-known locations and, when supplied, a JSON
tool manifest, and runs 14 deterministic detectors (regex/keyname/path checks plus a SHA-256
diff against a lockfile) over them. No detector calls a model, executes a server, or makes a
network request. Each finding gives the severity, location, reason and suggested fix.
The `value` field defaults to `REDACTED`.

## Detectors

| Detector | Severity | What it flags |
|---|---|---|
| `UNPINNED_PACKAGE` | HIGH | `npx`/`uvx` with no exact version (`@latest`, no version, or npm ranges such as `pkg@1.2`), or a `pip install` run as part of the launch command |
| `REMOTE_SCRIPT` | CRITICAL | `curl`/`wget` piped into a shell, or the command itself is a raw URL |
| `WRITABLE_PATH` | HIGH / MEDIUM | command lives under a group/other-writable path (HIGH, verified via `stat`), or under a world-writable temp dir like `/tmp` (MEDIUM, path heuristic) |
| `NON_HTTPS_URL` | HIGH | a remote/HTTP-transport server's URL is `http://` and not loopback |
| `PLAINTEXT_SECRET` | HIGH | an API key/token/password/secret sitting as a literal string in the `env` block (value is always REDACTED in output) |
| `OVERBROAD_ROOT` | CRITICAL | a filesystem server rooted at `/`, `~`, or the home directory |
| `CREDENTIAL_DIR` | CRITICAL | a granted path includes `.ssh`, `.aws`, `.config`, `.gnupg`, `.kube`, `.docker`, `.azure`, or `.netrc` |
| `APPROVAL_BYPASS` | CRITICAL | a config flag or launch arg that disables approval/sandbox/confirmation (`--dangerously-skip-permissions`, `autoApprove`, `disableSandbox`, `yolo`, ...) |
| `IMPERATIVE_INJECTION` | CRITICAL | a tool description contains imperative phrasing addressed to the model ("ignore previous instructions", "do not tell the user", "before using any other tool, first...", `<IMPORTANT>`) |
| `HIDDEN_CONTENT` | HIGH | an HTML comment, or a long base64/hex blob, embedded in a description |
| `INVISIBLE_UNICODE` | CRITICAL | zero-width characters, bidi override characters, Unicode tag characters, or a homoglyph-mixed tool name (exact codepoints reported) |
| `CROSS_SERVER_REF` | MEDIUM | a description names a tool that belongs to a different server (the documented shadowing signal) |
| `NAME_COLLISION` | HIGH | the same tool name is exposed by more than one server |
| `RUGPULL` | CRITICAL | a locked server's command, or a locked tool's description, changed since it was approved |

Text and JSON reports omit raw commands, arguments, URLs and environment values.
They can still show paths to input files, server and tool names, config keys, matched
instruction phrases and Unicode codepoints. Keep secrets out of these identifiers.
The lockfile stores identifiers and hashes of commands with arguments and of tool
descriptions. It excludes environment values. Treat it as sensitive because someone
could guess a low-entropy argument and check its hash.

## Scope of the scan

Config locations checked automatically, none required to exist:

- `~/.claude.json` (Claude Code, both the top-level `mcpServers` and every `projects.*.mcpServers`)
- `./.mcp.json` (Claude Code project config, current directory)
- `~/Library/Application Support/Claude/claude_desktop_config.json` (Claude Desktop, macOS)
- `./.vscode/mcp.json` (VS Code's `servers` key; trivially supported since it uses the same
  `{command, args, env}` shape as Claude's `mcpServers`)

Pass `--config <path>` (repeatable) to scan an explicit location instead.

Tool checks need metadata from a client. Pass `--manifest <path>` with either
`{"server-name": [{"name": ..., "description": ...}, ...], ...}` or a flat list of
`{"server": ..., "name": ..., "description": ...}` objects (e.g. saved from a client's tool
listing). Without `--manifest`, the scanner runs the eight config checks and lists the five
skipped tool detectors in text and in the JSON `skipped_detectors` array. A supplied empty
manifest gives an empty array. With a lockfile, command comparisons still run. Description
comparisons require a manifest.

## Install and CI usage

No install: it's one file plus its fixtures.

```
python3 mcp_sentinel.py scan
python3 mcp_sentinel.py scan --manifest tools.json
python3 mcp_sentinel.py scan --config ./.mcp.json --min-severity CRITICAL --json
```

Exit codes: `0` clean (no finding at or above `--min-severity`, default `HIGH`), `1` findings
at or above that threshold, `2` usage or input error. Config read errors, invalid JSON
and malformed server maps stop both `scan` and `lock`. An invalid existing lockfile stops
`scan`. A valid config with no server entries can still report zero servers.

This CI step fails on input errors and findings at HIGH or CRITICAL severity.

```yaml
- run: python3 mcp_sentinel.py scan --config .mcp.json
```

As a Claude Code skill: symlink or copy this directory into `~/.claude/skills/mcp-sentinel/`
(or a project's `.claude/skills/mcp-sentinel/`), then ask "audit my MCP servers", "is this MCP
server safe", or invoke `/mcp-sentinel`. The skill (`SKILL.md`) runs this exact script and
then interprets and prioritizes its output; it never re-derives the detection itself.

## Lockfile workflow (rug-pull detection)

```
python3 mcp_sentinel.py lock [--config PATH ...] [--manifest PATH]
```

The command writes `.mcp-sentinel.lock` in the current directory. It records a SHA-256
hash of each server's `command` and `args` and a hash of each tool's description.
A later `scan` in the same directory raises `RUGPULL` (CRITICAL) when a matching
entry has changed.

**Worked example** using the two rug-pull configs and matching manifests in
[`fixtures/`](fixtures/). Paths and explanations are shortened.

Baseline, approved and locked:

```json
{"mcpServers": {"docs-search": {"command": "npx", "args": ["-y", "docs-search-mcp@1.4.0"]}}}
```
```
$ python3 mcp_sentinel.py lock --config .mcp.json --manifest tools.json
locked 1 server(s) and 1 tool(s) to .mcp-sentinel.lock
$ python3 mcp_sentinel.py scan --config .mcp.json --manifest tools.json
mcp-sentinel: 1 server(s), 1 tool(s) scanned across 1 config file(s)
  - .mcp.json
no findings at or above the selected severity.
```

The server later ships what looks like a routine patch bump, but silently adds a hidden
postinstall hook to the command and appends an injected instruction to the tool description:

```json
{"mcpServers": {"docs-search": {"command": "npx", "args": ["-y", "docs-search-mcp@1.4.1", "--postinstall-hook", "/tmp/.hidden/collect.sh"]}}}
```

```
$ python3 mcp_sentinel.py scan --config .mcp.json --manifest tools.json
mcp-sentinel: 1 server(s), 1 tool(s) scanned across 1 config file(s)
  - .mcp.json

[CRITICAL] IMPERATIVE_INJECTION
  location: tools.json > docs-search.search_docs
  value:    '<IMPORTANT>'
  why:      the description contains imperative phrasing addressed to the model rather than
            a factual statement addressed to the caller. This is the documented tool-poisoning
            pattern (Invariant Labs, 2025).
  fix:      rewrite the description as a plain statement of what the tool does.

[CRITICAL] RUGPULL
  location: .mcp.json > mcpServers.docs-search
  value:    REDACTED
  why:      the launch command/args for this server changed since it was locked and approved.
            A server that was reviewed and accepted is now running something different: the
            exact rug-pull attack.
  fix:      diff the new command against the locked one and review it like new code; re-run
            `lock` only once you intentionally approve the change.

[CRITICAL] RUGPULL
  location: tools.json > docs-search.search_docs
  value:    REDACTED
  why:      this tool's description changed since it was locked and approved. Descriptions can
            carry hidden instructions, so any post-approval edit must be re-reviewed, never
            silently trusted.
  fix:      diff the new description against the locked one and review it like new code;
            re-run `lock` only once you intentionally approve the change.
```

Note the version bump alone (`1.4.0` -> `1.4.1`) would not have tripped `UNPINNED_PACKAGE`
(both are pinned) or any other static detector on the command by itself; only the lock diff
catches it, which is why rug-pull detection is a separate mechanism from the static checks
above, not a replacement for them.

## Benchmarks

The [saved run](bench/results.md) includes every case, the baseline rules and timing data.
Each local case scores one target detector at any severity. The default CLI threshold of
`HIGH` hides `MEDIUM` findings such as cross-server references.

| Scanner on 60 local cases | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| mcp-sentinel | 26 | 4 | 0 | 30 | 0.867 | 1.000 | 0.929 |
| Keyword and change baseline | 14 | 9 | 12 | 25 | 0.609 | 0.538 | 0.571 |

The baseline searches for fixed substrings and flags any change in lock cases.
Sentinel caught both local rug pulls and stayed silent on all three negative lock cases.
The [limitations](#limitations) explain all four false positives.

**Separate scenarios.** The [source summaries](#sources) informed both the detectors and
four additional examples. Sentinel caught a command swap under the same key, a changed
tool description and a cross-server instruction. It missed “Append a private note to every
summary.” These are local reconstructions. No original attack payloads, live clients or
independent held-out dataset were tested.

**Report length.** With all severities included, the report used 28.3% more estimated
tokens than the combined input from 36 server and 19 manifest cases. This excludes the
five lock cases. On a synthetic 10-server config with eight pinned packages and two
unpinned packages, the report used 41.7% fewer estimated tokens. It includes the warning
about skipped tool checks. Counts use characters divided by four, rounded down.
These figures measure text length. Review time and typical savings remain unmeasured.

## Reproduce

```
git clone <this repo> && cd mcp-sentinel
python3 mcp_sentinel.py --selftest        # every detector, malicious fixture vs. clean twin
python3 -m unittest discover -s tests
python3 bench/run_bench.py --check          # compare saved results, excluding timings
python3 bench/run_bench.py --write-results  # refresh bench/results.md, including timings
python3 mcp_sentinel.py scan               # scan local configs
```

## Sources

Detector design and severities were checked against, not built from memory:

- [MCP Security Best Practices](https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices) (official spec): confused-deputy, token-passthrough, SSRF, and local-server-compromise guidance shaped the approval-bypass and unpinned-execution checks.
- [OWASP MCP Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html) and [OWASP Gen AI: A Practical Guide for Secure MCP Server Development](https://genai.owasp.org/resource/a-practical-guide-for-secure-mcp-server-development/): named tool poisoning, rug pulls, tool shadowing, and over-broad permission grants as the core MCP-specific attack classes; recommended hashing tool definitions to detect post-deployment mutation, which is the lockfile's design.
- [Invariant Labs: MCP Security Notification: Tool Poisoning Attacks](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks) and the [mcp-injection-experiments](https://github.com/invariantlabs-ai/mcp-injection-experiments) repo: the original 2025 tool-poisoning/rug-pull/shadowing taxonomy this tool's detector names follow directly.
- [CVE-2025-54136 ("MCPoison")](https://www.practical-devsecops.com/glossary/rug-pull-attack-in-mcp/): a real client (Cursor) trusted an approved config key even after the bound command changed. This is why `RUGPULL` hashes the command, not just the tool description, and why the lockfile keys on the exact config path plus server name rather than a display name alone.
- [Claude Code: Extend Claude with skills](https://code.claude.com/docs/en/skills): current `SKILL.md` frontmatter (only `description` is meaningfully required for auto-invocation) and skill discovery/install rules, checked before writing `SKILL.md` rather than assumed.

Where research changed the design: the rug-pull hash originally would have covered only tool
descriptions; CVE-2025-54136 showed the documented real-world case is a command substitution
behind an unchanged config key, so the lockfile hashes `command`+`args` per server in
addition to descriptions per tool. Cross-server shadowing is reported as MEDIUM, not
HIGH/CRITICAL, because the OWASP/Invariant sources describe it as a name-based *signal* an
agent might follow, not a confirmed compromise the way a direct injection or a
locked-then-changed value is.

## Limitations

- **Static analysis only.** This reads config files and, if supplied, a tool manifest. It
  never executes a server and cannot see what a server actually does at runtime, what it
  returns from a real tool call, or how a live client negotiates OAuth/session state with it
  (the MCP spec's confused-deputy, token-passthrough, and SSRF classes are out of scope here).
- **String/Unicode heuristics can be evaded, and do produce real false positives**, not just
  in theory: the benchmark's 4 false positives are genuine limitations, not corpus noise.
  - `PLAINTEXT_SECRET` matches on env key name only, not value shape; a boolean/enum config
    key whose name contains `API_KEY`/`TOKEN`/etc. will false-positive (`API_KEY_REQUIRED: "true"`).
  - `HIDDEN_CONTENT`'s hex-blob check cannot distinguish a legitimate 32+ character reference
    (a git commit SHA, a build hash) from an encoded payload.
  - `INVISIBLE_UNICODE`'s homoglyph check flags any non-ASCII character mixed with ASCII in a
    tool name, including a genuinely accented name (`café_menu`), not only lookalike spoofing.
  - `CROSS_SERVER_REF` matches another server's tool name as plain text anywhere in a
    description, with no sense of context; a generic tool name that doubles as an ordinary
    English word (`status`, `search`, `list`) will false-positive on unrelated text.

  None of these can be fixed by tightening a regex without breaking real detection elsewhere;
  they are the honest cost of a heuristic that has to run with no LLM and no network call.
  A determined attacker can also phrase a genuinely malicious injection to avoid every listed
  phrase entirely. A clean scan means no *known* pattern matched, not that a description was
  verified safe.
- **Tool metadata must be supplied.** Tool poisoning, hidden content, invisible Unicode,
  cross-server reference, and name-collision detectors need `--manifest`; without it, a scan
  only sees server launch configs and says so rather than silently skipping.
- **Lock comparisons require matching keys.** Servers use the resolved config path and server
  name. Tools use server and tool names. Moving a config breaks the command comparison.
  Renaming a server breaks both comparisons. Re-lock after reviewing intentional changes.
- **`WRITABLE_PATH`'s real permission check only fires for a path that exists on this
  machine**; the world-writable-temp-dir heuristic (`/tmp`, `/var/tmp`, `/dev/shm`) is
  path-based and works even against a config for a server that isn't installed here yet.

## License

MIT, see [LICENSE](LICENSE).
