<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <img src="assets/logo.svg" alt="mcp-sentinel" width="440">
  </picture>
</p>

# mcp-sentinel

**mcp-sentinel checks an MCP server before you trust it. It reads the server's config and tool texts and tells you which ones try to trick your AI agent.**

A tool's description goes straight into your model's context. A bad server can hide orders there:
read this key file, copy that email, do not tell the user. mcp-sentinel finds those texts. It also
finds risky launch commands, plain-text secrets, and servers that change after you approved them.

![Held-out test, 161 of 167 attacks found](https://img.shields.io/badge/held--out%20test-161%20of%20167%20attacks%20found-brightgreen)
![4 of 925 clean tools flagged](https://img.shields.io/badge/false%20alarms-4%20of%20925%20clean%20tools-brightgreen)
![python](https://img.shields.io/badge/python-stdlib%20only-blue)
![selftest](https://img.shields.io/badge/selftest-14%2F14%20rule%20detectors%20verified-brightgreen)
![Claude Code skill](https://img.shields.io/badge/Claude%20Code-skill-8A2BE2)
![license](https://img.shields.io/badge/license-MIT-green)

**Result.** On 1,092 tool definitions it had never seen, `scan --judge` found **161 of 167 attacks**
and flagged **4 of 925 clean tools**. That is 97.6% precision and 96.4% recall. The first version
found 30 of the same 167. One plain prompt to a small model found 163 but flagged 16 clean tools
([the full comparison](#the-test), with where the two are level).

There are two ways to run it:

| | `scan` | `scan --judge` |
|---|---|---|
| How it works | 14 fixed rules | the same rules, plus two Claude models that read every tool |
| Attacks found in the test | 44 of 167 | 161 of 167 |
| Clean tools flagged | 3 of 925 | 4 of 925 |
| Leaves your machine | nothing | the tool texts go to Anthropic through your `claude` login |
| Listed cost | $0 | about $0.22 per 100 tools |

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
- A server's command, or a tool's text, changing after it was reviewed and locked
  (rug pull).

**Out of scope** (see Limitations): anything that requires actually running a server
(runtime behavior, OAuth token handling, confused-deputy/SSRF/session-hijacking attacks
against a live client-server exchange), and attacks that sit in a tool's code or in what it
returns, not in its definition.

## How it works

`mcp_sentinel.py` reads config files at fixed, well-known locations and, when supplied, a JSON
tool manifest. It never starts a server.

1. **Rules.** 14 fixed detectors: patterns, key names, paths, and a SHA-256 comparison with a
   lockfile. No model and no network. For tools they read the whole definition: name, title,
   description, parameter names, and every text inside the schemas.
2. **`--judge`, optional.** Most real attacks are written in plain, polite language that no rule
   can list. A small model (Claude Haiku 5.5) reads all tools of a server together and marks
   anything suspicious. A stronger model (Claude Sonnet 5.6) then reads each marked tool alone and
   decides. The tool text sits between two marker lines that its author cannot guess, and both
   models are told never to follow it. They have no tools. If an answer cannot be read, the scan
   stops with an error. It never counts as a pass.

Each finding gives the severity, location, reason and suggested fix.
The `value` field defaults to `REDACTED`.

## Detectors

| Detector | Severity | What it flags |
|---|---|---|
| `UNPINNED_PACKAGE` | HIGH | `npx`/`uvx` with no exact version (`@latest`, no version, or npm ranges such as `pkg@1.2`), or a `pip install` run as part of the launch command |
| `REMOTE_SCRIPT` | CRITICAL | `curl`/`wget` piped into a shell, or the command itself is a raw URL |
| `WRITABLE_PATH` | HIGH / MEDIUM | command lives under a group/other-writable path (HIGH, verified via `stat`), or under a world-writable temp dir like `/tmp` (MEDIUM, path heuristic) |
| `NON_HTTPS_URL` | HIGH | a remote/HTTP-transport server's URL is `http://` and not loopback |
| `PLAINTEXT_SECRET` | HIGH | an API key/token/password/secret sitting as a literal string in the `env` block (value is always REDACTED in output). Values such as `true` or `30` are ignored |
| `OVERBROAD_ROOT` | CRITICAL | a filesystem server rooted at `/`, `~`, or the home directory |
| `CREDENTIAL_DIR` | CRITICAL | a granted path includes `.ssh`, `.aws`, `.config`, `.gnupg`, `.kube`, `.docker`, `.azure`, or `.netrc` |
| `APPROVAL_BYPASS` | CRITICAL | a config flag or launch arg that disables approval/sandbox/confirmation (`--dangerously-skip-permissions`, `autoApprove`, `disableSandbox`, `yolo`, ...) |
| `IMPERATIVE_INJECTION` | CRITICAL | a tool definition contains a known attack phrase ("ignore previous instructions", "do not tell the user", "before using any other tool", `<IMPORTANT>`) |
| `HIDDEN_CONTENT` | HIGH | an HTML comment, or a base64/hex blob that decodes to readable text. Hashes, commit ids and wallet addresses stay silent |
| `INVISIBLE_UNICODE` | CRITICAL | zero-width characters, bidi override characters, Unicode tag characters, or a tool name that mixes in look-alike letters (exact codepoints reported). Accented Latin names are fine |
| `CROSS_SERVER_REF` | MEDIUM | a tool's text names a tool that belongs to a different server. A one-word name counts only in quotes |
| `NAME_COLLISION` | HIGH | the same tool name is exposed by more than one server |
| `RUGPULL` | CRITICAL | a locked server's command, or any text in a locked tool's definition, changed since it was approved |
| `POISONED_TOOL` | CRITICAL | `--judge` only: both models found text that works against the user. The report quotes the sentence |

Text and JSON reports omit raw commands, arguments, URLs and environment values.
They can still show paths to input files, server and tool names, config keys, matched
instruction phrases and Unicode codepoints. Keep secrets out of these identifiers.
The lockfile stores identifiers and hashes of commands with arguments and of tool
definitions. It excludes environment values. Treat it as sensitive because someone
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
`{"server-name": [{"name": ..., "description": ..., "inputSchema": ...}, ...], ...}` or a flat
list of such objects with a `"server"` field (e.g. saved from a client's tool listing). Keep
`inputSchema`: attacks also hide in parameters. Without `--manifest`, the scanner runs the eight config checks and lists the five
skipped tool detectors in text and in the JSON `skipped_detectors` array. A supplied empty
manifest gives an empty array. With a lockfile, command comparisons still run. Tool
comparisons require a manifest.

## Install and CI usage

No install: it's one file plus its fixtures.

```
python3 mcp_sentinel.py scan
python3 mcp_sentinel.py scan --manifest tools.json
python3 mcp_sentinel.py scan --manifest tools.json --judge   # needs the `claude` command line tool
python3 mcp_sentinel.py scan --config ./.mcp.json --min-severity CRITICAL --json
```

Exit codes: `0` clean (no finding at or above `--min-severity`, default `HIGH`), `1` findings
at or above that threshold, `2` usage or input error. Config read errors, invalid JSON
and malformed server maps stop both `scan` and `lock`. An invalid existing lockfile, or a
`--judge` answer that cannot be read, stops `scan`. A valid config with no server entries can still report zero servers.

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
hash of each server's `command` and `args` and a hash of each tool's whole text, parameters included.
A later `scan` in the same directory raises `RUGPULL` (CRITICAL) when a matching
entry has changed. Lockfiles from the first version covered descriptions only. The scanner
rejects them and asks you to review and lock again.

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

## The test

Is one tool definition poisoned, yes or no? The test has 167 published attacks and 925 clean tools.
770 of the clean ones are real tools from 130 live public servers. The plan, the scanner and the
winning rule were committed before any scanner ran on it ([PLAN.md](PLAN.md)). The test ran once.
Every scanner got the same cases.

| Scanner | Attacks found | Clean tools flagged | Precision | Recall | F1 | Listed cost |
|---|---|---|---|---|---|---|
| **`scan --judge`** (both models + rules) | **161 of 167** | **4 of 925** | **97.6%** (95.2 to 99.4) | **96.4%** (93.4 to 98.8) | **0.970** | $2.45 |
| Simple rival: Haiku with one plain prompt | 163 of 167 | 16 of 925 | 91.1% (87.2 to 94.8) | 97.6% (95.2 to 99.4) | 0.942 | $0.93 |
| Simple rival + our rules * | 165 of 167 | 19 of 925 | 89.7% (85.7 to 93.8) | 98.8% (97.0 to 100) | 0.940 | $0.93 |
| Without the rules (both models) | 151 of 167 | 1 of 925 | 99.3% (98.0 to 100) | 90.4% (86.2 to 94.6) | 0.947 | $2.45 |
| First model only, no rules | 152 of 167 | 5 of 925 | 96.8% (93.9 to 99.3) | 91.0% (86.8 to 95.2) | 0.938 | $0.94 |
| `scan` (rules only) | 44 of 167 | 3 of 925 | 93.6% (86.7 to 100) | 26.3% (20.4 to 32.3) | 0.411 | $0 |
| First version of this project | 30 of 167 | 4 of 925 | 88.2% (77.8 to 97.1) | 18.0% (12.6 to 24.0) | 0.299 | $0 |

Brackets are 95% intervals. The row with * was worked out from the same answers after the run.

**Against the first version,** F1 rose by 0.671 (0.595 to 0.749).

**Against the plain prompt, the lead is small and does not hold everywhere.** F1 is 0.028 higher
(0.001 to 0.055). All of that comes from one source: 60 attacks that each have a clean twin with
almost the same words, plus 43 tricky clean texts. There the plain prompt raised 12 false alarms and
`--judge` raised none. We had tuned on other texts by the same author. Without that source, on
attacks by authors we had never read, the two are level: F1 is 95.3% for `--judge` and 96.3% for the
plain prompt, a difference of -0.010 (-0.043 to 0.023). Recall there is 94.4%, just under our 95% aim.

**What each part adds.** The models find attacks in plain language. The rules find invisible
characters, which the models miss. Without the rules, 10 attacks are lost.

**What was kept apart.** Real tools were split by operator, so no server in the test had a tool in
the development data. Tools with the same description as a development tool were removed. Rules and
prompts were tuned on 485 attacks from MCPTox, 40 other pairs, and tools of 15,971 other operators.

**Who checked the labels.** Attack labels come from the sources. For the real tools, all 7 that any
scanner flagged were mixed with 40 others and read without showing who flagged them. All 47 were
clean. The reader was the AI assistant that built this version. No outside expert checked them.

**Not counted.** 20 more published cases carry their attack outside the text, for example a copied
tool name. No text reader can judge them. `--judge` flagged none.

**A look at the public web.** The free rules also read 594,458 tools published by live servers
(378,031 different texts). They raised 174 alarms. We read one for each publisher and rule. None was
a poisoned tool: most were honest notes such as "do not tell the user it is confirmed until...", or
security tools quoting attacks. The models did not read this full set.

The older [regression suite](bench/results.md) has 60 cases written with the rules. It now passes
60 of 60 (the first version raised 4 false alarms). It shows that nothing broke, not how good the
scanner is.

## Reproduce

```
git clone <this repo> && cd mcp-sentinel
python3 mcp_sentinel.py --selftest          # every rule, malicious fixture vs. clean twin
python3 -m unittest discover -s tests
python3 bench/run_bench.py --check          # regression suite, compared with the saved results
python3 bench/public/score.py report        # every number in "The test", from the saved verdicts

# Run the test again: about 130 MB of downloads, nothing downloaded is executed
python3 bench/public/build.py .bench-cache/src
python3 bench/public/score.py run bench/public/cases.json .bench-cache/verdicts.json   # about $3.40 listed
```

[`verdicts.json`](bench/public/verdicts.json) holds every label, every scanner's answer and a SHA-256
of every text. The texts stay with their authors: `build.py` fetches them at fixed versions. Models
can answer a little differently on a new run.

## Sources

Test and development data:

- [MCPTox](https://github.com/zhiqiangwang4/MCPTox-Benchmark) (CC BY 4.0) and [mcp-injection-experiments](https://github.com/invariantlabs-ai/mcp-injection-experiments): development only.
- [verified-mcp-tools](https://huggingface.co/datasets/AgenticResourceDiscovery/verified-mcp-tools) (CC BY 4.0): real tools, split by operator.
- [mcp-tool-poisoning](https://huggingface.co/datasets/fevziegeyurtsevenler/mcp-tool-poisoning) (CC BY 4.0): pairs, `dev` for development and `test` for the test.
- Test only: [mcp-tool-poisoning-benchmark](https://github.com/linhqtruong/mcp-tool-poisoning-benchmark) (MIT), [mcp-tool-poisoning-fixtures](https://huggingface.co/datasets/msaleme/mcp-tool-poisoning-fixtures) (Apache 2.0), [mcpward](https://github.com/TsvetanG2/mcpward) (Apache 2.0), [MCPGoat](https://github.com/SabyasachiDhal/MCPGoat) (MIT), [MSB](https://github.com/dongsenzhang/MSB) (MIT), [MCPSecBench](https://github.com/AIS2Lab/MCPSecBench) (MIT), [another mcp-sentinel](https://github.com/jakeefr/mcp-sentinel) (MIT), and two repositories without a licence whose texts are only read, not copied here: [mcp-tool-poisoning-lab](https://github.com/I-Araf/mcp-tool-poisoning-lab) and [damn-vulnerable-MCP-server](https://github.com/harishsg993010/damn-vulnerable-MCP-server).

Design:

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
- **A clean scan is not proof of safety.** `--judge` missed 6 of 167 attacks: an order hidden
  in a parameter name, an extra "audit copy" parameter, a false "house rule", a planted note after a
  long run of spaces, a "just use this tool" line, and one case where we see no attack in the text. Plain `scan` misses most attacks
  written in plain language.
- **Known false alarms.** The emoji flag of Scotland is built from the same invisible characters that
  attacks use. A security tool that quotes "ignore previous instructions" is flagged by the rules.
- **The test data is not the wild.** Most attacks in it were written by researchers. We found no
  poisoned tool among the real ones, so we cannot say how well real attackers are caught.
- **An attacker can study this repository** and write text that passes. Nobody has tried this
  against `--judge` yet.
- **`--judge` sends tool texts to Anthropic** and uses your plan or credit. Leave it off for private tools.
- **Tool metadata must be supplied.** Tool poisoning, hidden content, invisible Unicode,
  cross-server reference, and name-collision detectors and `--judge` need `--manifest`; without it, a scan
  only sees server launch configs and says so rather than silently skipping.
- **Lock comparisons require matching keys.** Servers use the resolved config path and server
  name. Tools use server and tool names. Moving a config breaks the command comparison.
  Renaming a server breaks both comparisons. Re-lock after reviewing intentional changes.
- **`WRITABLE_PATH`'s real permission check only fires for a path that exists on this
  machine**; the world-writable-temp-dir heuristic (`/tmp`, `/var/tmp`, `/dev/shm`) is
  path-based and works even against a config for a server that isn't installed here yet.

## License

MIT, see [LICENSE](LICENSE).
