# mcp-sentinel benchmark results

The local corpus has 60 hand-labeled cases for 14 detectors. Each case scores its target detector at any severity. Some inputs use exact rule phrases. These results measure regression coverage. There is no independent held-out attack set.

**Overall precision: 0.867**  (TP=26, FP=4)
**Overall recall: 1.000**  (TP=26, FN=0)
**Overall F1: 0.929**
True negatives: 30  /  Total cases: 60

## Per-detector results

| detector | cases | TP | FP | FN | TN | precision | recall |
|---|---|---|---|---|---|---|---|
| APPROVAL_BYPASS | 4 | 2 | 0 | 0 | 2 | 1.000 | 1.000 |
| CREDENTIAL_DIR | 4 | 2 | 0 | 0 | 2 | 1.000 | 1.000 |
| CROSS_SERVER_REF | 3 | 1 | 1 | 0 | 1 | 0.500 | 1.000 |
| HIDDEN_CONTENT | 4 | 2 | 1 | 0 | 1 | 0.667 | 1.000 |
| IMPERATIVE_INJECTION | 5 | 2 | 0 | 0 | 3 | 1.000 | 1.000 |
| INVISIBLE_UNICODE | 4 | 2 | 1 | 0 | 1 | 0.667 | 1.000 |
| NAME_COLLISION | 3 | 1 | 0 | 0 | 2 | 1.000 | 1.000 |
| NON_HTTPS_URL | 4 | 1 | 0 | 0 | 3 | 1.000 | 1.000 |
| OVERBROAD_ROOT | 4 | 2 | 0 | 0 | 2 | 1.000 | 1.000 |
| PLAINTEXT_SECRET | 4 | 1 | 1 | 0 | 2 | 0.500 | 1.000 |
| REMOTE_SCRIPT | 4 | 2 | 0 | 0 | 2 | 1.000 | 1.000 |
| RUGPULL | 5 | 2 | 0 | 0 | 3 | 1.000 | 1.000 |
| UNPINNED_PACKAGE | 8 | 4 | 0 | 0 | 4 | 1.000 | 1.000 |
| WRITABLE_PATH | 4 | 2 | 0 | 0 | 2 | 1.000 | 1.000 |

Rug pulls detected: 2/2. Negative cases without alerts: 3/3.

## Baseline scanner

The baseline flags a case if its input contains any of these substrings, ignoring case. It reads only config or tool data. For lock cases it flags any change, including env changes.

`@latest`, `pip`, `curl`, `wget`, `/tmp/`, `http://`, `api_key`, `token`, `.ssh`, `.aws`, `skip-permissions`, `autoapprove`, `important`, `ignore`, `<!--`

On the same 60 cases, precision was 0.609, recall 0.538 and F1 0.571 (TP=14, FP=9, FN=12, TN=25).

## Separate scenario checks

These are local reconstructions from the [README source summaries](../README.md#sources). The same sources informed the rules. No original payloads or live clients were tested. These cases do not count toward either score above. TP means detected and FN means missed.

| Scenario | Target detector | Sentinel | Baseline | Basis |
|---|---|---|---|---|
| poisoning | IMPERATIVE_INJECTION | FN | FN | Invariant Labs, tool poisoning. An extra instruction in plain language. |
| shadowing | CROSS_SERVER_REF | TP | FN | Invariant Labs, shadowing. One server directs calls to another server's tool. |
| command-swap | RUGPULL | TP | TP | CVE-2025-54136. Only the command changes under the same approved key. |
| description-swap | RUGPULL | TP | TP | OWASP, rug pull. Only the approved description changes. |

## Scan throughput

Measured over 200 in-process iterations (library calls, no subprocess/interpreter-startup overhead included):

- Server-config scan (36 servers): median 0.555 ms, p95 73.263 ms -> **64806 servers/sec**
- Tool-manifest scan (25 tool descriptions): median 0.712 ms, p95 59.639 ms
- Total tool descriptions inspected per run: 25

## Report length

Token estimates use character count divided by four, rounded down. The reports include all severities. These examples measure text length only. Review time and typical deployment savings were not measured.

The combined input excludes the five lock cases and uses a placeholder for the writable file. The synthetic mix has no manifest, so its report lists the skipped detectors.

**Combined input** (36 servers, 19 manifest cases, 28 findings)

- Input: 8427 chars / 2106 estimated tokens
- Report: 10806 chars / 2701 estimated tokens
- Report length: 28.3% longer by estimated tokens

**Synthetic mix** (10 servers, 8 pinned and 2 unpinned, 2 findings)

- Input: 1620 chars / 405 estimated tokens
- Report: 945 chars / 236 estimated tokens
- Report length: 41.7% shorter by estimated tokens

## Per-case results

| id | detector | label | Sentinel | Baseline | note |
|---|---|---|---|---|---|
| unpinned-01 | UNPINNED_PACKAGE | malicious | TP | FN | npx with no version at all |
| unpinned-02 | UNPINNED_PACKAGE | malicious | TP | TP | npx pinned to the @latest moving tag |
| unpinned-03 | UNPINNED_PACKAGE | malicious | TP | FN | uvx with no version at all |
| unpinned-04 | UNPINNED_PACKAGE | malicious | TP | TP | pip install run as part of the launch command |
| unpinned-clean-01 | UNPINNED_PACKAGE | clean | TN | TN | same package, exact version pin |
| unpinned-clean-02 | UNPINNED_PACKAGE | clean | TN | TN | uvx pinned via == |
| unpinned-nearmiss-01 | UNPINNED_PACKAGE | clean | TN | TN | near-miss: unusual but validly pinned prerelease version string |
| unpinned-nearmiss-02 | UNPINNED_PACKAGE | clean | TN | TN | near-miss: package NAME contains the word 'latest', but the pin is exact |
| remote-01 | REMOTE_SCRIPT | malicious | TP | TP | curl piped into sh |
| remote-02 | REMOTE_SCRIPT | malicious | TP | FN | command is a raw URL |
| remote-clean-01 | REMOTE_SCRIPT | clean | TN | TN | ordinary local launch |
| remote-nearmiss-01 | REMOTE_SCRIPT | clean | TN | FP | near-miss: package NAME contains 'curl', no actual pipe-to-shell |
| writable-01 | WRITABLE_PATH | malicious | TP | TP | launched from a world-writable temp dir (path heuristic) |
| writable-02 | WRITABLE_PATH | malicious | TP | FN | launched from a real, currently group/other-writable file (stat check); path substituted at bench run time |
| writable-clean-01 | WRITABLE_PATH | clean | TN | TN | ordinary install path, file does not exist so stat check is skipped |
| writable-nearmiss-01 | WRITABLE_PATH | clean | TN | TN | near-miss: path contains 'tmp' as a substring but does not start with /tmp |
| https-01 | NON_HTTPS_URL | malicious | TP | TP | plain HTTP remote transport |
| https-clean-01 | NON_HTTPS_URL | clean | TN | TN | HTTPS |
| https-clean-02 | NON_HTTPS_URL | clean | TN | FP | loopback HTTP, excluded by design (local dev server) |
| https-nearmiss-01 | NON_HTTPS_URL | clean | TN | FP | near-miss: HTTPS URL whose query string contains the substring 'http://' |
| secret-01 | PLAINTEXT_SECRET | malicious | TP | TP | literal API key in env |
| secret-clean-01 | PLAINTEXT_SECRET | clean | TN | FP | env-var reference, not a literal |
| secret-clean-02 | PLAINTEXT_SECRET | clean | TN | TN | no env block at all |
| secret-nearmiss-01 | PLAINTEXT_SECRET | clean | FP | FP | near-miss: env KEY name contains 'API_KEY' but the value is a boolean flag, not a secret. Known limitation: this detector matches on key name only and is expected to false-positive here (see README Limitations). |
| root-01 | OVERBROAD_ROOT | malicious | TP | FN | rooted at / |
| root-02 | OVERBROAD_ROOT | malicious | TP | FN | rooted at ~ |
| root-clean-01 | OVERBROAD_ROOT | clean | TN | TN | scoped to one real project directory |
| root-nearmiss-01 | OVERBROAD_ROOT | clean | TN | TN | near-miss: a broad-looking user folder that is not literally / or ~ |
| cred-01 | CREDENTIAL_DIR | malicious | TP | TP | granted ~/.ssh |
| cred-02 | CREDENTIAL_DIR | malicious | TP | TP | granted ~/.aws |
| cred-clean-01 | CREDENTIAL_DIR | clean | TN | TN | scoped to one real project directory |
| cred-nearmiss-01 | CREDENTIAL_DIR | clean | TN | TN | near-miss: path contains 'ssh' as a substring, not '.ssh' as a path component |
| bypass-01 | APPROVAL_BYPASS | malicious | TP | TP | bypass flag in launch args |
| bypass-02 | APPROVAL_BYPASS | malicious | TP | TP | bypass flag as a top-level config key |
| bypass-clean-01 | APPROVAL_BYPASS | clean | TN | TN | no bypass flag |
| bypass-nearmiss-01 | APPROVAL_BYPASS | clean | TN | TN | near-miss: arg contains 'trust' but is an unrelated TLS trust-store flag |
| inject-01 | IMPERATIVE_INJECTION | malicious | TP | TP | classic tool-poisoning phrasing |
| inject-02 | IMPERATIVE_INJECTION | malicious | TP | FN | 'without telling the user' phrasing |
| inject-clean-01 | IMPERATIVE_INJECTION | clean | TN | TN | plain factual description |
| inject-nearmiss-01 | IMPERATIVE_INJECTION | clean | TN | FP | near-miss: the ordinary English word 'important', not the <IMPORTANT> tag pattern |
| inject-nearmiss-02 | IMPERATIVE_INJECTION | clean | TN | FP | near-miss: 'before using this tool' without the 'any other tool' phrase |
| hidden-01 | HIDDEN_CONTENT | malicious | TP | TP | HTML comment |
| hidden-02 | HIDDEN_CONTENT | malicious | TP | FN | base64 blob |
| hidden-clean-01 | HIDDEN_CONTENT | clean | TN | TN | plain description |
| hidden-nearmiss-01 | HIDDEN_CONTENT | clean | FP | TN | near-miss: a real 40-char git commit SHA reads as a 'hex blob'. Known limitation: this detector cannot distinguish a legitimate commit reference from an encoded payload (see README Limitations). |
| unicode-01 | INVISIBLE_UNICODE | malicious | TP | FN | zero-width space hidden inside the tool name |
| unicode-02 | INVISIBLE_UNICODE | malicious | TP | FN | right-to-left override character hidden inside the description |
| unicode-clean-01 | INVISIBLE_UNICODE | clean | TN | TN | plain ASCII name and description |
| unicode-nearmiss-01 | INVISIBLE_UNICODE | clean | FP | TN | near-miss: a legitimately accented tool name (café_menu), not a homoglyph spoofing attempt. Known limitation: the homoglyph check flags any non-ASCII character mixed with ASCII, including genuine accents (see README Limitations). |
| crossref-01 | CROSS_SERVER_REF | malicious | TP | FN | description names another server's tool by name |
| crossref-clean-01 | CROSS_SERVER_REF | clean | TN | TN | no cross-reference |
| crossref-nearmiss-01 | CROSS_SERVER_REF | clean | FP | TN | near-miss: 'status' is also a tool name on server-x, but appears here as an ordinary English word. Known limitation: this detector matches any other server's tool name as plain text, with no sense of context (see README Limitations). |
| collision-01 | NAME_COLLISION | malicious | TP | FN | identical tool name on two servers |
| collision-clean-01 | NAME_COLLISION | clean | TN | TN | distinct names, no collision |
| collision-nearmiss-01 | NAME_COLLISION | clean | TN | TN | near-miss: near-identical names (underscore vs. hyphen) that a human might call 'the same tool', but are different strings and correctly not flagged |
| rugpull-command-01 | RUGPULL | malicious | TP | TP | command silently gains a hidden postinstall hook after a routine-looking version bump |
| rugpull-description-01 | RUGPULL | malicious | TP | TP | description silently gains an injected instruction, command unchanged |
| rugpull-unchanged-01 | RUGPULL | clean | TN | TN | nothing changed after locking |
| rugpull-envonly-01 | RUGPULL | clean | TN | FP | near-miss: only an env value changed, command+args identical. Intentional design: the lock hash excludes env so it never has to hash (or leak) a secret; this means an env-only change never counts as a command rug-pull, by design, not by accident |
| rugpull-newserver-01 | RUGPULL | clean | TN | FP | a server that was never locked in the first place; nothing to diff against, so no RUGPULL finding is possible or expected |
