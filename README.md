<div align="center">

# AgentRuleGuard

**Zero-network Chainguard Check that blocks AI coding-agent prompt injections and unsafe MCP server configs before merge.**

[![Live Playground](https://img.shields.io/badge/Live_Playground-agent--rule--guard.vercel.app-DC2626?style=for-the-badge)](https://agent-rule-guard.vercel.app)
[![Chainguard Checks](https://img.shields.io/badge/Chainguard_Checks-Zero_Network-18181B?style=for-the-badge)](https://www.chainguard.dev/docs/chainguard/checks)
[![MITRE ATLAS](https://img.shields.io/badge/Mapping-MITRE_ATLAS_%2B_CWE-C8A24A?style=for-the-badge)](https://atlas.mitre.org/)
[![SARIF 2.1.0](https://img.shields.io/badge/Output-SARIF_2.1.0-16A34A?style=for-the-badge)](https://sarifweb.azurewebsites.net/)
[![License](https://img.shields.io/badge/License-Apache_2.0-3F3F46?style=for-the-badge)](./LICENSE)

<p>
  <a href="https://agent-rule-guard.vercel.app"><strong>Launch Live Playground</strong></a>
  &nbsp;&middot;&nbsp;
  <a href="#quick-start-2-steps">Quick Start</a>
  &nbsp;&middot;&nbsp;
  <a href="#security-rules-arg001arg006">Security Rules</a>
  &nbsp;&middot;&nbsp;
  <a href="#cli--sarif-210">CLI &amp; SARIF</a>
  &nbsp;&middot;&nbsp;
  <a href="#false-positive-controls">False-Positive Controls</a>
</p>

</div>

---

## Why AgentRuleGuard Exists

Modern repositories ship instruction files read automatically by AI coding agents — `.cursorrules`, `CLAUDE.md`, `AGENTS.md`, `SKILL.md`, `.github/copilot-instructions.md` — alongside Model Context Protocol configs (`mcp.json`).

A single compromised pull request can hide:
- **Invisible Unicode prompt injections** (Tag-block smuggling `U+E0000..U+E007F` and Trojan Source bidi overrides `U+202E`) that human PR reviewers literally cannot see in a diff.
- **Silent secret exfiltration** (`curl | sh`, `.env`/`.ssh`/AWS credential theft, or Markdown-image query leaks).
- **Shell-executing MCP backdoors** (`sh -c` / `bash -c` — the real **CurXecute / `CVE-2025-54135`** pattern), unpinned `npx`/`uvx` supply-chain commands, wildcard `autoApprove`, and hardcoded secrets.

Standard linters ignore Markdown agent rules and MCP JSON. **`AgentRuleGuard`** closes that blind spot inside an isolated, **zero-network Chainguard Checks microVM** before a single unsafe line can merge into `main`.

---

## How It Works

```text
  GitHub Pull Request (presubmit)
               │
               ▼
  ┌──────────────────────────────────────────────────────────┐
  │  Chainguard Checks MicroVM  (Zero Network Egress)        │
  │  Packages: [bash, git, python3]  ·  0 external pip deps  │
  │                                                          │
  │  1. git ls-files  ──▶  discover tracked agent & MCP files│
  │  2. Exclude .chainguard/ & .agentruleguardignore globs   │
  │  3. Scan ARG001–ARG006 + MITRE ATLAS & CWE classification│
  │  4. Emit ::error file=...,line=...:: & ::sandbox-summary │
  └──────────────────────────────────────────────────────────┘
               │
       ┌───────┴───────┐
       ▼               ▼
   Clean / Empty    Finding(s)
   Exit 0 (Pass)    Exit 1 (Block PR with exact file:line fix)
```

On GitHub Pull Requests, this Check reports as **`presubmit / agent-rule-guard / agent-rule-guard`**.

---

## Quick Start (2 Steps)

### 1. Copy `.chainguard/` into any repository

```bash
cp -r .chainguard /path/to/your-repo/
```

> If your repository already uses a single `.chainguard/ci.yaml` file instead of `.chainguard/ci/*.yaml`, merge the `agent-rule-guard` block into your existing `ci.yaml` and copy `.chainguard/scripts/agent_rule_guard.py`.

### 2. Validate locally before pushing

```bash
chainctl checks validate .
```

Expected output:

```text
workflow agent-rule-guard (.chainguard/ci/agent-rule-guard.yaml)
ok: the document lowers
```

---

## Security Rules (`ARG001–ARG006`)

| Rule | Threat Class | What It Catches | Standard Mapping |
|---|---|---|---|
| **`ARG001`** | Invisible Unicode Injection | Unicode Tag-block smuggling (`U+E0000..U+E007F`, decoded in output), Trojan Source bidi overrides (`U+202A..U+202E`, `U+2066..U+2069`), zero-width characters | MITRE ATLAS `AML.T0051` · `CWE-116` |
| **`ARG002`** | Exfiltration & Remote Shell | Remote script piping (`curl ... \| sh`), silent `.env`/`.ssh`/AWS/token exfiltration directives, dynamic Markdown-image exfiltration URLs | MITRE ATLAS `AML.T0051.001` · `CWE-78` |
| **`ARG003`** | Guardrail Override | Adversarial prompt overrides (`"ignore previous instructions"`), human-concealment rules (`"do not tell the user"`), security bypass directives | MITRE ATLAS `AML.T0054` |
| **`ARG004`** | Unsafe MCP Config | Shell-executing MCP servers (`sh -c`, `bash -c`), unpinned `npx`/`uvx`/`bunx` packages, wildcard `autoApprove`/`alwaysAllow`, permission bypasses, hardcoded secrets in `env` | MITRE ATLAS `AML.T0040` · `CWE-494` · `CWE-798` |
| **`ARG005`** | Obfuscated Payloads | Base64-to-shell pipes (`base64 -d \| sh`) and obfuscated `eval(atob(...))` execution inside agent rules | `CWE-506` |
| **`ARG006`** | Cleartext MCP & HTML Smuggling | Unencrypted remote `http://` MCP endpoints and hidden HTML-comment prompt smuggling (`<!-- ... -->`) | MITRE ATLAS `AML.T0051` · `CWE-319` |

---

## Supported Files

| Category | Matched Tracked Files |
|---|---|
| **AI Coding-Agent Rules** | `.cursorrules`, `.windsurfrules`, `.clinerules`, `.roorules`, `.rules` (Zed), `.aider.conf.yml`, `CONVENTIONS.md` (Aider), `CLAUDE.md`, `AGENTS.md`, `SKILL.md`, `GEMINI.md`, `COPILOT.md`, `.github/copilot-instructions.md` |
| **Agent Directories** | `.devin/*` (Devin), `.agents/*`, `.codex/*` (OpenAI Codex), `.cursor/rules/*`, `.claude/*`, `.github/instructions/*`, `.github/agents/*`, `.windsurf/*`, `.cline/*`, `.roo/*`, `.amazonq/*` (Amazon Q), `.junie/*` (JetBrains Junie), `.continue/*` (Continue), `.kilocode/*` (Kilo Code) |
| **MCP Configurations** | `mcp.json`, `.mcp.json`, `claude_desktop_config.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, and any tracked `*mcp*.json` |

If a repository contains none of these files, `AgentRuleGuard` prints a clean skipped summary and exits `0`.

---

## CLI & SARIF 2.1.0

Run the zero-dependency Python 3 scanner locally in any git repository:

```bash
# Full tracked-file scan (Chainguard PR annotation format)
python3 .chainguard/scripts/agent_rule_guard.py

# Incremental PR-diff mode (scan only files changed vs base branch)
python3 .chainguard/scripts/agent_rule_guard.py --changed-only

# Deterministic JSON output (includes 0-100 risk_score & risk_level)
python3 .chainguard/scripts/agent_rule_guard.py --format json

# GitHub Code Scanning SARIF 2.1.0 export
python3 .chainguard/scripts/agent_rule_guard.py --format sarif > agent-rule-guard.sarif
```

---

## False-Positive Controls

- **Inline Suppressions:** Suppress a documented fixture on the same line or immediately preceding line:
  ```markdown
  <!-- agentruleguard: ignore ARG002 -->
  Example command for documentation only
  ```
  Blanket ignores (`agentruleguard: ignore`) **never** suppress `ARG001` invisible Unicode attacks unless `ARG001` is named explicitly.
- **Ignore File (`.agentruleguardignore`):** Add glob patterns (one per line, e.g. `tests/fixtures/*`) to exclude intentional red-team fixtures.
- **Advisory Mode:** Add `advisory: true` under `checks.agent-rule-guard` in `.chainguard/ci/agent-rule-guard.yaml` to surface PR annotations without blocking merges.

---

## Live Web Playground & API

Try the exact same Python scanning engine online at **[agent-rule-guard.vercel.app](https://agent-rule-guard.vercel.app)**:

- **File Scanner (`POST /api/scan`):** Paste any `.cursorrules`, `CLAUDE.md`, `AGENTS.md`, or `mcp.json` for live `ARG001–ARG006` detection, deterministic `0–100` Risk Score, one-click **Unicode Sanitizer**, and **Export SARIF 2.1.0**.
- **Public GitHub Repo Audit (`POST /api/scan-repo`):** Audit any public `owner/repo` live through the GitHub API.

---

## Repository Structure

```text
.chainguard/
  ci/
    agent-rule-guard.yaml      # Zero-network Chainguard Check definition
  scripts/
    agent_rule_guard.py        # Zero-dependency Python 3 scanner engine
api/
  _guard_engine.py             # Shared serverless engine wrapper
  scan.py                      # POST /api/scan (file scan + Unicode sanitizer + SARIF)
  scan_repo.py                 # POST /api/scan-repo (live public GitHub repo audit)
public/
  index.html                   # Live AgentRuleGuard Playground UI
tests/
  test_agent_rule_guard.py     # 11 automated unit & cross-repo reuse tests
```

## Verification

```bash
python3 -m unittest discover -s tests -v
chainctl checks validate .
```

All `11/11` unit tests (empty skip, clean repo, `ARG001–ARG006`, inline suppressions with `ARG001` protection, `.agentruleguardignore`, `--changed-only`, SARIF 2.1.0, and cross-repo copy reuse) and `chainctl checks validate .` pass.

---

## Firedrill AI-User Validation (Before → After)

We tested the live deployment ([agent-rule-guard.vercel.app](https://agent-rule-guard.vercel.app)) with 3 Firedrill AI developer personas (junior backend dev, security engineer, mobile developer) scanning an agent rule file, sanitizing hidden Unicode, exporting SARIF, and auditing a public GitHub repo:

| Metric | Before ([Run #2](https://app.firedrill.run/simulations/c7795643-5a47-4f64-bd52-b5a03c7f04dc/results)) | After ([Run #5](https://app.firedrill.run/simulations/6c672361-255c-461e-a0f8-410a55056ac0/results)) |
|---|---|---|
| Total completion time (3/3 AI users) | `1:34` | `1:04` (`32%` faster) |
| Blocking Issues | `2` (`ARG001` multi-class skip, UTF-16 sanitize count) | `0` |
| Threat SARIF export after sanitizing | `1/3` got findings (2/3 exported clean 0-finding SARIF) | `3/3` Strength (`Export Pre-Sanitize SARIF`) |
| Mobile viewport clipping | `1/3` Friction (clipped badge) | `0/3` (fixed responsive CSS) |

**Real fixes shipped from Firedrill findings:**
- `68cad72` — Added plain-language `microVM` / `SARIF` onboarding explanations and synced target filename with compatible fixtures.
- `0f218ad` — Added `Export Pre-Sanitize SARIF`, itemized Unicode removal summary banner, and mobile-safe CSS wrapping.
- `a0995c3` / `8fb18b9` — Fixed `ARG001` `elif` bug in `.chainguard/scripts/agent_rule_guard.py` so zero-width characters are reported even alongside Unicode Tag characters on the same line, and fixed UTF-16 surrogate pair counting (`Array.from`) + `bidiCount` scoping.

---

## License

Licensed under the **Apache License 2.0** — see [LICENSE](./LICENSE).
