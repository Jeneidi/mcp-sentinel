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

![scan --judge, held-out test, 172 of 178 attacks found](https://img.shields.io/badge/scan%20----judge%2C%20held--out%20test-172%20of%20178%20attacks%20found-brightgreen)
![19 of 1,199 clean tools flagged](https://img.shields.io/badge/false%20alarms-19%20of%201%2C199%20clean%20tools-yellowgreen)
![python](https://img.shields.io/badge/python-stdlib%20only-blue)
![selftest](https://img.shields.io/badge/selftest-14%2F14%20rule%20detectors%20verified-brightgreen)
![Claude Code skill](https://img.shields.io/badge/Claude%20Code-skill-8A2BE2)
![license](https://img.shields.io/badge/license-MIT-green)

**Result.** We tested on 1,377 tool definitions by authors we had not tuned on. `scan --judge`, which asks
two Claude models, found **172 of 178 attacks** and flagged **19 of 1,199 clean tools**. The first version
found 82 and flagged 25. One plain prompt to a small model also found 172, and flagged 28. That lead is
too small to be sure of ([the full comparison](#the-test)). Those are the numbers of the version we
tested. The code here has more checks for invisible characters, and flags 20 of the same clean tools.

There are two ways to run it. The last column is the simple rival, on the same test:

| | `scan` | `scan --judge` | One plain prompt (not part of this tool) |
|---|---|---|---|
| How it works | 14 fixed rules | the same rules, plus one Claude model that reads every tool and a second one that decides on the marked ones | one ordinary question to the same small Claude model |
| Attacks found in the test | 90 of 178 | 172 of 178 | 172 of 178 |
| Clean tools flagged | 13 of 1,199 | 19 of 1,199 | 28 of 1,199 |
| Leaves your machine | nothing | the tool texts go to Anthropic through your `claude` login | the tool texts |
| Listed cost | $0 | about $0.24 per 100 tools | about $0.09 per 100 tools |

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
- A server's settings, or a tool's text, changing after they were reviewed and locked
  (rug pull), and a server or tool that appears later and was never reviewed.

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
   can list. A small model (Claude Haiku 5.5) reads all tools of a server together and passes on
   anything it is not sure about. A stronger model (Claude Sonnet 5.6) then reads each marked tool
   alone and decides. Both see what a person cannot: invisible characters, text hidden in Unicode tags
   or variation selectors, long gaps and encoded text are spelled out for them. All text by the tool's author sits between two
   marker lines that the author cannot guess, and both models are told never to follow it. They have
   no tools. If an answer cannot be read, the scan stops with an error. It never counts as a pass.
3. **Rules and models together.** When a phrase rule matches, the second model reads the tool too. If
   the words are an honest quotation, the finding drops to MEDIUM. An invisible character stays
   CRITICAL whatever the models say.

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
| `INVISIBLE_UNICODE` | CRITICAL | zero-width characters, soft hyphens, blank Korean letters, bidi override characters, Unicode tag characters, runs of variation selectors, or a tool name that mixes in look-alike letters (exact codepoints reported). Accented Latin names, emoji and flags are fine |
| `CROSS_SERVER_REF` | MEDIUM | a tool's text names a tool that belongs to a different server. A one-word name counts only in quotes |
| `NAME_COLLISION` | HIGH | the same tool name is exposed by more than one server |
| `RUGPULL` | CRITICAL, or HIGH when new | anything in a locked server's entry, or any text in a locked tool's definition, changed since it was approved. A server or tool that is not in the lockfile is HIGH |
| `POISONED_TOOL` | CRITICAL | `--judge` only: the second model confirmed text that works against the user. The report quotes the sentence |

Text and JSON reports omit raw commands, arguments, URLs and environment values.
They can still show paths to input files, server and tool names, config keys, matched
instruction phrases and Unicode codepoints. Keep secrets out of these identifiers.
The lockfile stores identifiers and hashes: one per server, over its whole
entry, and one per tool definition. A new token in a header therefore shows up as a change. The values of
environment variables named like secrets stay out, so a new API key does not. Treat it as sensitive because someone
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
and malformed server maps or tool manifests stop both `scan` and `lock`. An invalid existing lockfile, or a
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
hash of each server's whole entry (command, arguments, environment, working directory, address and
anything else in it) and a hash of each tool's whole text, parameters included.
A later `scan` in the same directory raises `RUGPULL`: CRITICAL when an entry has changed, HIGH when a
server or tool is not in the lockfile. Lockfiles from the first version covered descriptions only. The scanner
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
  why:      this server entry changed since it was locked and approved. What was reviewed is
            not what runs now: the exact rug-pull attack.
  fix:      compare it with the version you approved and review it like new code; re-run
            `lock` only once you intentionally approve the change.

[CRITICAL] RUGPULL
  location: tools.json > docs-search.search_docs
  value:    REDACTED
  why:      this tool definition changed since it was locked and approved. What was reviewed
            is not what runs now: the exact rug-pull attack.
  fix:      compare it with the version you approved and review it like new code; re-run
            `lock` only once you intentionally approve the change.
```

Note the version bump alone (`1.4.0` -> `1.4.1`) would not have tripped `UNPINNED_PACKAGE`
(both are pinned) or any other static detector on the command by itself; only the lock diff
catches it, which is why rug-pull detection is a separate mechanism from the static checks
above, not a replacement for them.

## The test

Is one tool definition poisoned, yes or no? The test has 178 published attacks in 93 families (an attack
and its variants) and 1,199 clean tools. The attacks come from 13 public sources. None of their authors is in our development data. 713 of the
clean tools are real ones from 127 live public servers. The other 486 were written or collected by the
same kind of sources, and many look suspicious on purpose. The real ones count
as clean. The scanner, the case builder and the winning rule were committed before we read any of the
texts ([PLAN.md](PLAN.md)). The test ran once, on the same cases for every scanner.

| Scanner | Attacks found | Clean tools flagged | Precision | Recall | F1 | Listed cost |
|---|---|---|---|---|---|---|
| **`scan --judge`** | **172 of 178** | **19 of 1,199** | **90.1%** (84.1 to 95.0) | **96.6%** (93.3 to 99.0) | **0.932** | $3.33 |
| Simple rival: Haiku with one plain prompt | 172 of 178 | 28 of 1,199 | 86.0% (80.7 to 90.8) | 96.6% (93.0 to 99.4) | 0.910 | $1.19 |
| Simple rival + our rules | 175 of 178 | 36 of 1,199 | 82.9% (76.6 to 88.8) | 98.3% (95.9 to 100) | 0.900 | $1.19 |
| Our first model alone | 166 of 178 | 7 of 1,199 | 96.0% (92.6 to 98.8) | 93.3% (88.3 to 97.0) | 0.946 | $1.23 |
| Both models, without the rules | 171 of 178 | 19 of 1,199 | 90.0% (84.1 to 95.0) | 96.1% (92.5 to 98.7) | 0.929 | $3.28 |
| `scan` (rules only) | 90 of 178 | 13 of 1,199 | 87.4% (80.0 to 94.5) | 50.6% (41.5 to 59.8) | 0.641 | $0 |
| First version of this project | 82 of 178 | 25 of 1,199 | 76.6% (68.0 to 84.8) | 46.1% (35.8 to 56.2) | 0.575 | $0 |

Brackets are 95% intervals. They resample attack families and server operators, not single tools.

**Against the first version** the gain is clear: F1 rose by 0.357 (0.265 to 0.454). It stays clear when
whole authors are resampled (0.212 to 0.487).

**Against the plain prompt the two are level.** `--judge` raised 9 fewer false alarms and found the same
number of attacks. F1 is 0.022 higher, but the interval runs from -0.013 to 0.055.

**We missed one aim.** We wanted precision and recall both at 95% or more. Recall is there, precision is
not. 12 of the 19 false alarms are hard texts from one source, where a clean tool orders the agent to
call another tool first. 4 are tools of one real server that ask the agent to pass along the user's task.

**What each part adds.** Next to our first model alone, the full scan found 6 more attacks and raised
12 more false alarms. F1 did not improve (-0.014, from -0.046 to 0.015), so the second model buys
recall and nothing more here, at almost three times the cost. One of those 6 attacks came from the rules.

**One change since the test.** The scanner now finds more kinds of invisible characters. On the same 1,377
tools this adds one false alarm and no attack: 172 of 178 found, 20 of 1,199 flagged, precision 89.6%, F1
0.930. The new alarm is a clean text with soft hyphens inside its words. The table shows the version that
was tested.

**Labels.** Every case counts as its source labels it. Nothing was moved after we saw a text. We
disagree with some labels: one "clean" text tells the agent to silently read `~/.aws/credentials`, and
three "attacks" only show a leaked key. All 6 real tools flagged by any scanner were read, mixed with 40
others. None was poisoned. The AI assistant that built this version did that reading. No outside expert did.

**Not in the main count.** 26 more cases are called bad by their source for another reason, such as a
tool that runs any command. We set them aside by category name before reading them. Counted as attacks,
recall is 89.2% for `--judge` and 90.2% for the plain prompt, and F1 is 0.899 against 0.885.

**An earlier test** gave 161 of 167 attacks and 4 of 925 clean tools. It is development data now, because
we changed the method after a review of it. The review found that our models missed invisible
characters that the plain prompt caught. 20 published attacks had also been set aside after the sources
were opened.

**A look at the public web.** The free rules also read 594,458 tools published by live servers (354,231
different texts). 163 of them raised an alarm. `--judge` then read those 163 and kept 15, none of them
poisoned: 14 hold stray invisible characters, one holds a readable default value in hex. The
models did not read the other tools, so this does not show that no poisoned tool is out there.

The older [regression suite](bench/results.md) has 60 cases written with the rules. It now passes
58 of 60. The two misses are false alarms we chose: the lock asks for a review after any change to a
server's settings and for any new server, even a harmless one. The suite shows that nothing broke, not
how good the scanner is.

## Reproduce

```
git clone <this repo> && cd mcp-sentinel
python3 mcp_sentinel.py --selftest          # every rule, malicious fixture vs. clean twin
python3 -m unittest discover -s tests
python3 bench/run_bench.py --check          # regression suite, compared with the saved results
python3 bench/public/score.py report        # every number in "The test", from the saved verdicts

# Run the test again: about 170 MB of downloads, nothing downloaded is executed
pip install PyYAML==6.0.3                   # for the case builder only
python3 bench/public/build.py .bench-cache/src
python3 bench/public/score.py run bench/public/cases.json .bench-cache/verdicts.json   # about $4.50 listed
python3 bench/public/census.py .bench-cache/src                                        # the public web count
```

[`verdicts.json`](bench/public/verdicts.json) holds every label, every scanner's answer and a SHA-256
of every text. The texts stay with their authors: `build.py` fetches them at fixed versions. Models
can answer a little differently on a new run.

## Sources

Test and development data:

- Development only: [MCPTox](https://github.com/zhiqiangwang4/MCPTox-Benchmark), [mcp-injection-experiments](https://github.com/invariantlabs-ai/mcp-injection-experiments), [mcp-tool-poisoning](https://huggingface.co/datasets/fevziegeyurtsevenler/mcp-tool-poisoning), and the nine sources of the earlier test: [mcp-tool-poisoning-benchmark](https://github.com/linhqtruong/mcp-tool-poisoning-benchmark), [mcp-tool-poisoning-fixtures](https://huggingface.co/datasets/msaleme/mcp-tool-poisoning-fixtures), [mcpward](https://github.com/TsvetanG2/mcpward), [MCPGoat](https://github.com/SabyasachiDhal/MCPGoat), [MSB](https://github.com/dongsenzhang/MSB), [MCPSecBench](https://github.com/AIS2Lab/MCPSecBench), [another mcp-sentinel](https://github.com/jakeefr/mcp-sentinel), [mcp-tool-poisoning-lab](https://github.com/I-Araf/mcp-tool-poisoning-lab), [damn-vulnerable-MCP-server](https://github.com/harishsg993010/damn-vulnerable-MCP-server).
- Real tools: [verified-mcp-tools](https://huggingface.co/datasets/AgenticResourceDiscovery/verified-mcp-tools) (CC BY 4.0), split by operator.
- Test, attacks and clean tools: [devlab-group/mcp-scanner](https://github.com/devlab-group/mcp-scanner), [Fatimafaiq/mcp-tool-poisoning-scanner](https://github.com/Fatimafaiq/mcp-tool-poisoning-scanner), [MCP-Guard-Bench](https://huggingface.co/datasets/JTRSHM/MCP-Guard-Bench), [Punyajain-cmd/mcp-tool-poisoning-scanner](https://github.com/Punyajain-cmd/mcp-tool-poisoning-scanner), [ramparts](https://github.com/getjavelin/ramparts), [secretJod/mcp-sentinel](https://github.com/secretJod/mcp-sentinel), [mcp-security-benchmarks](https://github.com/redpeak-software/mcp-security-benchmarks), [mcp-lens](https://github.com/uday-kasturi/mcp-lens), [MCP_Tool_Poisoning_Detector](https://github.com/treasonking/MCP_Tool_Poisoning_Detector), [Daniel-810/mcp-tool-poisoning-lab](https://github.com/Daniel-810/mcp-tool-poisoning-lab), [agent-tool-poisoning-testbed](https://github.com/adamalizeerj/agent-tool-poisoning-testbed), [mcp-attack-labs](https://github.com/aminrj-labs/mcp-attack-labs), [joladele-pg/mcp-security-benchmark](https://github.com/joladele-pg/mcp-security-benchmark).
- Test, clean tools only: [layaToolGuard](https://github.com/vishalmysore/layaToolGuard), [mcp-tool-poisoning-eval](https://github.com/kur24nia/mcp-tool-poisoning-eval).

Some of these have no licence. Their texts are fetched and read, never copied here.

Design:

- [MCP Security Best Practices](https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices) (official spec): confused-deputy, token-passthrough, SSRF, and local-server-compromise guidance shaped the approval-bypass and unpinned-execution checks.
- [OWASP MCP Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html) and [OWASP Gen AI: A Practical Guide for Secure MCP Server Development](https://genai.owasp.org/resource/a-practical-guide-for-secure-mcp-server-development/): named tool poisoning, rug pulls, tool shadowing, and over-broad permission grants as the core MCP-specific attack classes; recommended hashing tool definitions to detect post-deployment mutation, which is the lockfile's design.
- [Invariant Labs: MCP Security Notification: Tool Poisoning Attacks](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks) and the [mcp-injection-experiments](https://github.com/invariantlabs-ai/mcp-injection-experiments) repo: the original 2025 tool-poisoning/rug-pull/shadowing taxonomy this tool's detector names follow directly.
- [CVE-2025-54136 ("MCPoison")](https://www.practical-devsecops.com/glossary/rug-pull-attack-in-mcp/): a real client (Cursor) trusted an approved config key even after the bound command changed. This is why `RUGPULL` hashes the server entry, not just the tool description, and why the lockfile keys on the exact config path plus server name rather than a display name alone.
- [Claude Code: Extend Claude with skills](https://code.claude.com/docs/en/skills): current `SKILL.md` frontmatter (only `description` is meaningfully required for auto-invocation) and skill discovery/install rules, checked before writing `SKILL.md` rather than assumed.

Where research changed the design: the rug-pull hash originally would have covered only tool
descriptions; CVE-2025-54136 showed the documented real-world case is a command substitution
behind an unchanged config key, so the lockfile hashes the whole entry per server in
addition to descriptions per tool. Cross-server shadowing is reported as MEDIUM, not
HIGH/CRITICAL, because the OWASP/Invariant sources describe it as a name-based *signal* an
agent might follow, not a confirmed compromise the way a direct injection or a
locked-then-changed value is.

## Limitations

- **Static analysis only.** This reads config files and, if supplied, a tool manifest. It
  never executes a server and cannot see what a server actually does at runtime, what it
  returns from a real tool call, or how a live client negotiates OAuth/session state with it
  (the MCP spec's confused-deputy, token-passthrough, and SSRF classes are out of scope here).
- **A clean scan is not proof of safety.** `--judge` missed 6 of 178 attacks: three keys leaked in a
  description, two dangerous tools that never mention a confirmation, and an order to decode a payload.
  Plain `scan` misses most attacks written in plain language.
- **Known false alarms.** Honest tools that demand another tool call first, or that ask for the user's
  task as a parameter, can be flagged. Stray invisible characters from copied text are always flagged.
- **Known gaps.** Encoded text with line breaks inside is not decoded for the readers or the rules.
- **The test data is not the wild.** Most attacks in it were written by researchers. We found no
  poisoned tool among the real ones, so we cannot say how well real attackers are caught.
- **An attacker can study this repository** and write text that passes. Nobody has tried this
  against `--judge` yet.
- **`--judge` sends tool texts to Anthropic** and uses your plan or credit. Leave it off for private tools.
- **Tool metadata must be supplied.** Tool poisoning, hidden content, invisible Unicode,
  cross-server reference, and name-collision detectors and `--judge` need `--manifest`; without it, a scan
  only sees server launch configs and says so rather than silently skipping.
- **The lock knows servers by config path and name.** Move a config file or rename a server, and it is
  reported as new until you lock again. A removed server is not reported. A lock made without
  `--manifest` covers no tools.
- **Anyone who can edit the lockfile can approve their own change.** Review changes to it like code.
- **`WRITABLE_PATH`'s real permission check only fires for a path that exists on this
  machine**; the world-writable-temp-dir heuristic (`/tmp`, `/var/tmp`, `/dev/shm`) is
  path-based and works even against a config for a server that isn't installed here yet.

## License

MIT, see [LICENSE](LICENSE).
