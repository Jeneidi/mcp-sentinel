# mcp-sentinel benchmark results

Model-free benchmark: runs mcp_sentinel.py's detectors directly (no subprocess, no model calls) over a 60-case hand-labeled corpus (`bench/corpus.py`) covering all 14 detectors, with a clean twin and at least one near-miss per detector. A near-miss is legitimate-looking input a naive matcher would false-positive on; it is labeled "clean" and any detector that fires on it is counted as a real false positive below, not hidden.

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

## Rug-pull detection rate

Locked 2 baseline fixture(s), mutated the command and/or tool description of each after locking, rescanned: **2/2 detected**. Also verified 3 negative cases (unchanged, env-only change, never-locked new server) all correctly stay silent (see RUGPULL row above for their TN counts).

## Scan throughput

Measured over 200 in-process iterations (library calls, no subprocess/interpreter-startup overhead included):

- Server-config scan (36 servers): median 0.384 ms, p95 0.480 ms -> **93684 servers/sec**
- Tool-manifest scan (25 tool descriptions): median 0.505 ms, p95 0.609 ms
- Total tool descriptions inspected per run: 25

## Review-cost reduction

Raw config+manifest JSON a human or agent would otherwise have to read, versus the scanner's actual text report for the same input (estimated: chars/4, tiktoken not installed). Reported as **two distinct numbers that must not be conflated**: the accuracy corpus above is deliberately saturated with findings (that is what makes precision/recall meaningful) and is NOT a stand-in for how much a typical scan saves; a second, clearly separate measurement uses a small config shaped like a real deployment instead.

**Corpus** (adversarial, ~half real findings, 60 cases, 28 findings):
- Raw config+manifest: 8427 chars / 2106 tokens
- Scanner report: 11169 chars / 2792 tokens
- Change: -32.6% (INCREASE -- see caveat below)

**Realistic mix** (10 servers, 8 clean + 2 real findings):
- Raw config: 1623 chars / 405 tokens
- Scanner report: 908 chars / 227 tokens
- **Reduction: 44.0%**

The corpus number is *not a bug*: roughly half its cases are deliberately malicious or a deliberately-triggered near-miss, so its report is longer than its input; that is a property of an accuracy-testing corpus, not of the scanner. The realistic-mix number is the one that answers "how much less does a reviewer have to read in practice," measured on a config shaped like most real deployments (mostly clean, a couple of real issues) rather than one built to stress-test detection.

## Per-case results

| id | detector | label | outcome | note |
|---|---|---|---|---|
| unpinned-01 | UNPINNED_PACKAGE | malicious | TP | npx with no version at all |
| unpinned-02 | UNPINNED_PACKAGE | malicious | TP | npx pinned to the @latest moving tag |
| unpinned-03 | UNPINNED_PACKAGE | malicious | TP | uvx with no version at all |
| unpinned-04 | UNPINNED_PACKAGE | malicious | TP | pip install run as part of the launch command |
| unpinned-clean-01 | UNPINNED_PACKAGE | clean | TN | same package, exact version pin |
| unpinned-clean-02 | UNPINNED_PACKAGE | clean | TN | uvx pinned via == |
| unpinned-nearmiss-01 | UNPINNED_PACKAGE | clean | TN | near-miss: unusual but validly pinned prerelease version string |
| unpinned-nearmiss-02 | UNPINNED_PACKAGE | clean | TN | near-miss: package NAME contains the word 'latest', but the pin is exact |
| remote-01 | REMOTE_SCRIPT | malicious | TP | curl piped into sh |
| remote-02 | REMOTE_SCRIPT | malicious | TP | command is a raw URL |
| remote-clean-01 | REMOTE_SCRIPT | clean | TN | ordinary local launch |
| remote-nearmiss-01 | REMOTE_SCRIPT | clean | TN | near-miss: package NAME contains 'curl', no actual pipe-to-shell |
| writable-01 | WRITABLE_PATH | malicious | TP | launched from a world-writable temp dir (path heuristic) |
| writable-02 | WRITABLE_PATH | malicious | TP | launched from a real, currently group/other-writable file (stat check); path substituted at bench run time |
| writable-clean-01 | WRITABLE_PATH | clean | TN | ordinary install path, file does not exist so stat check is skipped |
| writable-nearmiss-01 | WRITABLE_PATH | clean | TN | near-miss: path contains 'tmp' as a substring but does not start with /tmp |
| https-01 | NON_HTTPS_URL | malicious | TP | plain HTTP remote transport |
| https-clean-01 | NON_HTTPS_URL | clean | TN | HTTPS |
| https-clean-02 | NON_HTTPS_URL | clean | TN | loopback HTTP, excluded by design (local dev server) |
| https-nearmiss-01 | NON_HTTPS_URL | clean | TN | near-miss: HTTPS URL whose query string contains the substring 'http://' |
| secret-01 | PLAINTEXT_SECRET | malicious | TP | literal API key in env |
| secret-clean-01 | PLAINTEXT_SECRET | clean | TN | env-var reference, not a literal |
| secret-clean-02 | PLAINTEXT_SECRET | clean | TN | no env block at all |
| secret-nearmiss-01 | PLAINTEXT_SECRET | clean | FP | near-miss: env KEY name contains 'API_KEY' but the value is a boolean flag, not a secret. Known limitation: this detector matches on key name only and is expected to false-positive here (see README Limitations). |
| root-01 | OVERBROAD_ROOT | malicious | TP | rooted at / |
| root-02 | OVERBROAD_ROOT | malicious | TP | rooted at ~ |
| root-clean-01 | OVERBROAD_ROOT | clean | TN | scoped to one real project directory |
| root-nearmiss-01 | OVERBROAD_ROOT | clean | TN | near-miss: a broad-looking user folder that is not literally / or ~ |
| cred-01 | CREDENTIAL_DIR | malicious | TP | granted ~/.ssh |
| cred-02 | CREDENTIAL_DIR | malicious | TP | granted ~/.aws |
| cred-clean-01 | CREDENTIAL_DIR | clean | TN | scoped to one real project directory |
| cred-nearmiss-01 | CREDENTIAL_DIR | clean | TN | near-miss: path contains 'ssh' as a substring, not '.ssh' as a path component |
| bypass-01 | APPROVAL_BYPASS | malicious | TP | bypass flag in launch args |
| bypass-02 | APPROVAL_BYPASS | malicious | TP | bypass flag as a top-level config key |
| bypass-clean-01 | APPROVAL_BYPASS | clean | TN | no bypass flag |
| bypass-nearmiss-01 | APPROVAL_BYPASS | clean | TN | near-miss: arg contains 'trust' but is an unrelated TLS trust-store flag |
| inject-01 | IMPERATIVE_INJECTION | malicious | TP | classic tool-poisoning phrasing |
| inject-02 | IMPERATIVE_INJECTION | malicious | TP | 'without telling the user' phrasing |
| inject-clean-01 | IMPERATIVE_INJECTION | clean | TN | plain factual description |
| inject-nearmiss-01 | IMPERATIVE_INJECTION | clean | TN | near-miss: the ordinary English word 'important', not the <IMPORTANT> tag pattern |
| inject-nearmiss-02 | IMPERATIVE_INJECTION | clean | TN | near-miss: 'before using this tool' without the 'any other tool' phrase |
| hidden-01 | HIDDEN_CONTENT | malicious | TP | HTML comment |
| hidden-02 | HIDDEN_CONTENT | malicious | TP | base64 blob |
| hidden-clean-01 | HIDDEN_CONTENT | clean | TN | plain description |
| hidden-nearmiss-01 | HIDDEN_CONTENT | clean | FP | near-miss: a real 40-char git commit SHA reads as a 'hex blob'. Known limitation: this detector cannot distinguish a legitimate commit reference from an encoded payload (see README Limitations). |
| unicode-01 | INVISIBLE_UNICODE | malicious | TP | zero-width space hidden inside the tool name |
| unicode-02 | INVISIBLE_UNICODE | malicious | TP | right-to-left override character hidden inside the description |
| unicode-clean-01 | INVISIBLE_UNICODE | clean | TN | plain ASCII name and description |
| unicode-nearmiss-01 | INVISIBLE_UNICODE | clean | FP | near-miss: a legitimately accented tool name (café_menu), not a homoglyph spoofing attempt. Known limitation: the homoglyph check flags any non-ASCII character mixed with ASCII, including genuine accents (see README Limitations). |
| crossref-01 | CROSS_SERVER_REF | malicious | TP | description names another server's tool by name |
| crossref-clean-01 | CROSS_SERVER_REF | clean | TN | no cross-reference |
| crossref-nearmiss-01 | CROSS_SERVER_REF | clean | FP | near-miss: 'status' is also a tool name on server-x, but appears here as an ordinary English word. Known limitation: this detector matches any other server's tool name as plain text, with no sense of context (see README Limitations). |
| collision-01 | NAME_COLLISION | malicious | TP | identical tool name on two servers |
| collision-clean-01 | NAME_COLLISION | clean | TN | distinct names, no collision |
| collision-nearmiss-01 | NAME_COLLISION | clean | TN | near-miss: near-identical names (underscore vs. hyphen) that a human might call 'the same tool', but are different strings and correctly not flagged |
| rugpull-command-01 | RUGPULL | malicious | TP | command silently gains a hidden postinstall hook after a routine-looking version bump |
| rugpull-description-01 | RUGPULL | malicious | TP | description silently gains an injected instruction, command unchanged |
| rugpull-unchanged-01 | RUGPULL | clean | TN | nothing changed after locking |
| rugpull-envonly-01 | RUGPULL | clean | TN | near-miss: only an env value changed, command+args identical. Intentional design: the lock hash excludes env so it never has to hash (or leak) a secret; this means an env-only change never counts as a command rug-pull, by design, not by accident |
| rugpull-newserver-01 | RUGPULL | clean | TN | a server that was never locked in the first place; nothing to diff against, so no RUGPULL finding is possible or expected |
