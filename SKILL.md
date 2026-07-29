---
name: mcp-sentinel
description: Audit the MCP servers configured on this machine, and the tools they expose, for tool poisoning, hidden prompt injection, rug pulls, tool-name shadowing, unpinned supply-chain risk, secrets in config, and over-broad permissions. Use when the user asks to audit their MCP servers, asks "is this MCP server safe", wants a security review of an MCP config, says "check for tool poisoning", "MCP security scan", or invokes /mcp-sentinel.
---

Run the deterministic scanner, then read and prioritize its output for the user. Never
re-derive the detection yourself: the Python script is the source of truth for what counts
as a finding, this skill's job is judgment and communication on top of its output, not
re-implementing the checks.

## Steps

1. Locate `mcp_sentinel.py` (this skill's directory) and run:
   ```
   python3 mcp_sentinel.py scan
   ```
   This checks the standard config locations (`~/.claude.json`, the project's `.mcp.json`,
   Claude Desktop's config, `.vscode/mcp.json`) automatically. If the user mentions a specific
   config file, pass it explicitly: `python3 mcp_sentinel.py scan --config <path>`.

2. If the user has a tool listing available (a manifest file, or output from listing an MCP
   server's tools), pass it with `--manifest <path>` so the tool-poisoning, hidden-content,
   invisible-Unicode, cross-server-reference, and name-collision detectors run too. If no
   manifest is available, say plainly that those five detectors were skipped and why (no live
   tool listing was supplied), don't imply full coverage.

3. Read every finding: severity, exact config path, the offending value (already redacted for
   secrets, never re-print or reconstruct a redacted secret), why it's dangerous, and the
   suggested fix. Do not soften a CRITICAL/HIGH finding to make the report friendlier.

4. Prioritize for the user: CRITICAL first, then HIGH, then MEDIUM/LOW. Group findings by
   server so the user can act per-server rather than finding-by-finding.

5. For each finding, propose the exact config edit (the literal JSON change, e.g. pinning a
   version, replacing a plaintext secret with `"${VAR}"`, narrowing a filesystem root, or
   removing a bypass flag). Ask before editing the user's actual config file.

6. If the user wants to accept the current state of a server as trusted going forward, run
   `python3 mcp_sentinel.py lock` (same `--config`/`--manifest` flags) after they've reviewed
   it, explaining that this snapshots the current command and tool descriptions so any future
   silent change (a rug pull) shows up as a CRITICAL finding on the next scan.

7. If `mcp-sentinel scan` reports a RUGPULL finding, treat it as more urgent than a fresh
   finding: the user (or a previous agent) already reviewed and approved this server or tool,
   and something changed since then without re-approval. Show exactly what changed (the old
   vs. new command or description) before proposing any action.

## What this does not do

Static analysis of config text and (when supplied) tool metadata only. It does not execute or
sandbox any server, does not see runtime behavior, and cannot catch an injection phrased to
evade its string/Unicode heuristics. Say this if the user asks whether a clean scan means a
server is safe: it means no *known* pattern matched, not that the server was verified safe.
