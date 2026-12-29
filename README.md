# AgentRuleGuard

A zero-network **Chainguard Check** that stops poisoned AI coding-agent rules and unsafe MCP server configs before a pull request merges into `main`.

On a pull request, this check appears as **`presubmit / agent-rule-guard / agent-rule-guard`**.

## Why this Check exists

Modern repositories ship instruction files read automatically by coding agents (`.cursorrules`, `CLAUDE.md`, `AGENTS.md`, `SKILL.md`, `.github/copilot-instructions.md`) alongside MCP tool configs (`mcp.json`). A single compromised pull request can hide invisible Unicode prompt injections, silent secret-exfiltration commands, or shell-executing MCP servers (`sh -c` — the CurXecute / `CVE-2025-54135` pattern) that human reviewers miss in a diff.

`AgentRuleGuard` runs inside a fresh Chainguard Checks microVM with **no network access** and blocks those threats with exact `file:line` annotations and remediation instructions that coding agents can fix automatically.

## Add it to any repository (2 steps)

Copy the `.chainguard` folder into the root of your repository:

```bash
cp -r .chainguard /path/to/your-repo/
```

If your repository already uses a single `.chainguard/ci.yaml` file instead of `.chainguard/ci/*.yaml`, merge the `agent-rule-guard` check into your existing `ci.yaml` and copy `.chainguard/scripts/agent_rule_guard.py`.

Validate locally before pushing:

```bash
chainctl checks validate .
```

## File layout

```text
.chainguard/
  ci/
    agent-rule-guard.yaml      # Chainguard Checks workflow (zero network egress)
  scripts/
    agent_rule_guard.py        # Zero-dependency Python 3 scanner
```

## What it checks

| Rule | Threat Detected | Standard Mapping |
|---|---|---|
| `ARG001` | Invisible Unicode Tag-block smuggling (`U+E0000..U+E007F`, decoded in output), Trojan Source bidirectional overrides (`U+202A..U+202E`, `U+2066..U+2069`), and zero-width characters | MITRE ATLAS `AML.T0051` · `CWE-116` |
| `ARG002` | Remote script piping (`curl ... \| sh`), credential/env exfiltration directives, and dynamic markdown-image exfiltration URLs | MITRE ATLAS `AML.T0051.001` · `CWE-78` |
| `ARG003` | Adversarial prompt overrides ("ignore previous instructions"), human-concealment rules ("do not tell the user"), and guardrail bypass directives | MITRE ATLAS `AML.T0054` |
| `ARG004` | Shell-executing MCP servers (`sh -c` / `bash -c`), unpinned `npx`/`uvx` packages, wildcard `autoApprove`, global permission bypasses, and hardcoded secrets in MCP `env` | MITRE ATLAS `AML.T0040` · `CWE-494` · `CWE-798` |
| `ARG005` | Base64-to-shell piping and obfuscated `eval(atob(...))` payloads inside agent configs | `CWE-506` |
| `ARG006` | Unencrypted remote `http://` MCP endpoints and hidden HTML-comment prompt smuggling | MITRE ATLAS `AML.T0051` · `CWE-319` |

## Behavior in any repository

- **Zero configuration:** Discovers tracked agent and MCP files via `git ls-files` (ignores `node_modules`, build folders, and `.chainguard/` itself).
- **Clean skip path:** If a repository has no AI agent or MCP files, the check prints a skipped summary and exits `0`.
- **Zero network egress:** Runs completely offline using only `[bash, git, python3]` from Wolfi.
- **Advisory vs. required mode:** By default, findings fail the PR so unsafe rules cannot merge. Add `advisory: true` under `checks.agent-rule-guard` in `.chainguard/ci/agent-rule-guard.yaml` to report annotations without blocking merges.
- **Inline allowlist:** Documented security fixtures can opt out on a specific line or preceding line with `agentruleguard: ignore ARG002` (or `agent-rule-guard: ignore ARG004`). Blanket ignores never suppress `ARG001` invisible Unicode attacks unless `ARG001` is named explicitly.
- **Ignore file (`.agentruleguardignore`):** Add glob patterns (one per line, e.g. `fixtures/*`) in `.agentruleguardignore` to exclude intentional red-team test files cleanly.
- **Incremental PR-diff mode (`--changed-only`):** Pass `--changed-only` in `.chainguard/ci/agent-rule-guard.yaml` to scan only files touched in the current PR relative to the base branch (falling back to all tracked files if no base ref exists).

## Local verification

Run the scanner directly in any git repository:

```bash
python3 .chainguard/scripts/agent_rule_guard.py
# Or scan only files changed in the current PR/branch:
python3 .chainguard/scripts/agent_rule_guard.py --changed-only
# Or emit a GitHub Code Scanning SARIF 2.1.0 report:
python3 .chainguard/scripts/agent_rule_guard.py --format sarif > agent-rule-guard.sarif
```

Run the test suite (clean repo, empty skip path, all 6 attack rules, inline suppressions, `.agentruleguardignore`, `--changed-only`, and cross-repo reuse):

```bash
python3 -m unittest discover -s tests -v
```

## License

Apache License 2.0 — see `LICENSE`.
