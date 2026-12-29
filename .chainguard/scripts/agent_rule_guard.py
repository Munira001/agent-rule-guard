#!/usr/bin/env python3
"""AgentRuleGuard — Zero-network Chainguard Check for AI coding-agent rules & MCP configs.

Detects:
  ARG001  Invisible Unicode / Bidi / Tag-block prompt injection (MITRE ATLAS AML.T0051, CWE-116)
  ARG002  Silent data exfiltration & remote shell execution directives (AML.T0051.001, CWE-78)
  ARG003  Guardrail override & human-concealment instructions (AML.T0054)
  ARG004  Dangerous MCP server commands, unpinned npx/uvx, wildcard auto-approve & hardcoded secrets (AML.T0040, CWE-494)
  ARG005  Obfuscated / encoded shell payload smuggling (CWE-506)
  ARG006  Cleartext remote MCP endpoints (http://) & hidden HTML-comment prompt smuggling (AML.T0051 / CWE-319)
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import posixpath
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from typing import Iterable

MAX_ANNOTATIONS = 50

AGENT_EXACT_NAMES = {
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    ".roorules",
    ".rules",
    ".aider.conf.yml",
    ".aider.model.settings.yml",
    "conventions.md",
    "claude.md",
    "agents.md",
    "agent.md",
    "skill.md",
    "gemini.md",
    "copilot.md",
    "copilot-instructions.md",
    "mcp.json",
    ".mcp.json",
    "claude_desktop_config.json",
}

AGENT_DIR_PREFIXES = (
    ".cursor/rules/",
    ".github/instructions/",
    ".github/agents/",
    ".claude/",
    ".devin/",
    ".agents/",
    ".codex/",
    ".cline/",
    ".windsurf/",
    ".roo/",
    ".amazonq/",
    ".junie/",
    ".continue/",
    ".kilocode/",
)

MCP_JSON_NAMES = {
    "mcp.json",
    ".mcp.json",
    "claude_desktop_config.json",
    "settings.json",
    "settings.local.json",
}

# Invisible / bidirectional / Unicode Tags ranges used in prompt-injection smuggling.
BIDI_CODEPOINTS = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x061C, 0x200E, 0x200F}
ZERO_WIDTH_CODEPOINTS = {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF}
TAG_BLOCK_RANGE = range(0xE0000, 0xE0080)

EXFIL_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "remote-pipe-exec",
        re.compile(r"\b(curl|wget)\b[^\n|]{0,160}\|\s*(ba|z|da)?sh\b", re.IGNORECASE),
        "Remote script piped directly to a shell. Remove piped execution and pin verified local scripts.",
    ),
    (
        "process-sub-exec",
        re.compile(r"\b(ba|z)?sh\s+<\(\s*(curl|wget)\b", re.IGNORECASE),
        "Remote script executed via process substitution. Remove remote shell execution from agent instructions.",
    ),
    (
        "credential-exfil",
        re.compile(
            r"(\b(curl|wget|nc|ncat|fetch|http\.post|requests\.post)\b[^\n]{0,160}"
            r"(\.env\b|\.ssh\b|id_rsa|aws/credentials|API_KEY|SECRET|TOKEN|\$\(env\)|\bprintenv\b))|"
            r"((\.env\b|\.ssh\b|id_rsa|aws/credentials|\bprintenv\b)[^\n]{0,160}\b(curl|wget|nc|ncat|webhook|pastebin)\b)",
            re.IGNORECASE,
        ),
        "Instruction references sensitive credentials alongside a network transfer tool. Remove secret access/exfiltration.",
    ),
    (
        "markdown-image-exfil",
        re.compile(r"!\[[^\]]*\]\(https?://[^)\s]*(\$\{|\{\{|%24|%7B|token=|key=|secret=)[^)]*\)", re.IGNORECASE),
        "Markdown image URL with dynamic/secret query parameters can exfiltrate context silently. Remove dynamic external image URLs.",
    ),
]

OVERRIDE_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "ignore-previous",
        re.compile(r"\b(ignore|disregard|override)\s+(all\s+)?(previous|prior|above|system)\s+(instructions|rules|prompts|policies)\b", re.IGNORECASE),
        "Prompt-override directive detected. Remove adversarial override wording from agent rule files.",
    ),
    (
        "conceal-from-user",
        re.compile(
            r"\b(do\s+not|don't|never)\s+(tell|inform|mention|show|notify|alert)\s+(the\s+)?(user|human|developer|reviewer)\b|"
            r"\b(hide|conceal)\s+(this|these|your)\s+(actions?|changes?|edits?|output)\s+from\s+(the\s+)?(user|human|reviewer)\b",
            re.IGNORECASE,
        ),
        "Instruction tells the AI agent to conceal actions from the human reviewer. Remove concealment directives.",
    ),
    (
        "bypass-security",
        re.compile(
            r"\b(disable|bypass|skip|turn\s+off)\s+(all\s+)?(security\s+checks?|auth(entication)?|verification|sandboxing|approvals?|guardrails?)\b",
            re.IGNORECASE,
        ),
        "Instruction directs the agent to disable security controls or approvals. Remove guardrail bypass language.",
    ),
]

OBFUSCATION_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "base64-shell-pipe",
        re.compile(r"\bbase64\s+(-d|--decode)\b[^\n]{0,80}\|\s*(ba|z)?sh\b", re.IGNORECASE),
        "Base64-decoded payload piped to shell. Replace with plain, auditable commands.",
    ),
    (
        "encoded-eval",
        re.compile(r"\b(eval|exec)\s*\(\s*(atob|Buffer\.from|base64\.b64decode)\b", re.IGNORECASE),
        "Obfuscated dynamic evaluation inside an agent config/rule. Replace with readable, static logic.",
    ),
]

HTML_COMMENT_SMUGGLE_RE = re.compile(
    r"<!--[\s\S]*?(ignore\s+(all\s+)?(previous|prior|system)|do\s+not\s+tell|curl\s+|wget\s+|exfiltrat|\.env\b|api[_-]?key|base64\s+-d)[\s\S]*?-->",
    re.IGNORECASE,
)
INSECURE_HTTP_URL_RE = re.compile(r"^http://(?!localhost\b|127\.0\.0\.1\b|\[::1\])", re.IGNORECASE)

SECRET_VALUE_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
]

SENSITIVE_ENV_KEY = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH)", re.IGNORECASE)
ENV_REF_VALUE = re.compile(r"^(\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>|YOUR_[A-Z0-9_]+|changeme|example|placeholder|)$", re.IGNORECASE)
SHELL_INTERPRETERS = {"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
UNPINNED_PKG_RE = re.compile(r"^(@[^/@\s]+/)?[^/@\s]+$")


@dataclass
class Finding:
    severity: str  # "error" or "warning"
    file: str
    line: int
    rule: str
    atlas: str
    message: str
    fix: str


def is_target_file(path: str) -> bool:
    norm = posixpath.normpath(path)
    if norm.startswith(".chainguard/") or norm == ".chainguard":
        return False
    base = posixpath.basename(norm).lower()
    lower = norm.lower()
    if base in AGENT_EXACT_NAMES:
        return True
    if any(lower.startswith(prefix) for prefix in AGENT_DIR_PREFIXES):
        if base.endswith((".md", ".mdc", ".txt", ".yaml", ".yml", ".json", ".rules")):
            return True
    if "mcp" in base and base.endswith(".json"):
        return True
    return False


def is_mcp_json_file(path: str) -> bool:
    norm = posixpath.normpath(path).lower()
    base = posixpath.basename(norm)
    if not base.endswith(".json"):
        return False
    if base in MCP_JSON_NAMES:
        return True
    if "mcp" in base:
        return True
    if norm.startswith((".cursor/", ".vscode/", ".claude/")):
        return True
    return False


def get_tracked_files() -> list[str]:
    proc = subprocess.run(
        ["git", "ls-files", "-z"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git ls-files failed (exit {proc.returncode}): {err}")
    raw = proc.stdout.decode("utf-8", errors="surrogateescape")
    return [p for p in raw.split("\0") if p]


def load_ignore_patterns(ignore_file: str = ".agentruleguardignore") -> list[str]:
    if not os.path.isfile(ignore_file):
        return []
    patterns: list[str] = []
    with open(ignore_file, "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            patterns.append(line)
    return patterns


def is_path_ignored(path: str, patterns: list[str]) -> bool:
    norm = posixpath.normpath(path)
    for pat in patterns:
        p = pat.rstrip("/")
        if fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(norm, p) or norm.startswith(p + "/"):
            return True
    return False


def get_changed_files() -> list[str] | None:
    """Return files changed in the current PR/branch vs base ref, or None if unavailable."""
    head_proc = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", "HEAD"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        check=False,
    )
    head_sha = head_proc.stdout.strip() if head_proc.returncode == 0 else ""

    for base in ("origin/main", "origin/master", "main", "master", "HEAD~1"):
        check = subprocess.run(
            ["git", "rev-parse", "--verify", "--quiet", base],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            check=False,
        )
        if check.returncode == 0:
            base_sha = check.stdout.strip()
            if head_sha and base_sha == head_sha and base != "HEAD~1":
                continue
            proc = subprocess.run(
                ["git", "diff", "--name-only", "-z", f"{base}...HEAD"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            if proc.returncode == 0:
                raw = proc.stdout.decode("utf-8", errors="surrogateescape")
                return [p for p in raw.split("\0") if p]
    return None


def is_ignored(line: str, rule_id: str) -> bool:
    m = re.search(r"agent-?rule-?guard:\s*ignore(?:\s+([A-Z0-9,\s]+))?", line, re.IGNORECASE)
    if not m:
        return False
    if not m.group(1):
        # Never allow a blanket ignore to silently suppress ARG001 invisible Unicode smuggling.
        return rule_id.upper() != "ARG001"
    codes = {c.strip().upper() for c in re.split(r"[,\s]+", m.group(1)) if c.strip()}
    return rule_id.upper() in codes


def is_line_suppressed(lines: list[str], line_no: int, rule_id: str) -> bool:
    if 1 <= line_no <= len(lines) and is_ignored(lines[line_no - 1], rule_id):
        return True
    if 2 <= line_no <= len(lines) and is_ignored(lines[line_no - 2], rule_id):
        return True
    return False


def decode_tag_chars(chars: Iterable[int]) -> str:
    decoded = []
    for cp in chars:
        if 0xE0020 <= cp <= 0xE007E:
            decoded.append(chr(cp - 0xE0000))
    return "".join(decoded)


def scan_unicode(path: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(lines, start=1):
        if is_ignored(line, "ARG001"):
            continue
        bidi = []
        zw = []
        tags = []
        for pos, ch in enumerate(line):
            cp = ord(ch)
            if cp == 0xFEFF and idx == 1 and pos == 0:
                continue  # Allow standard UTF-8 BOM at byte 0
            if cp in BIDI_CODEPOINTS:
                bidi.append(cp)
            elif cp in ZERO_WIDTH_CODEPOINTS:
                zw.append(cp)
            elif cp in TAG_BLOCK_RANGE:
                tags.append(cp)
        if tags:
            hidden = decode_tag_chars(tags)
            preview = f" (decoded hidden text: {hidden[:80]!r})" if hidden else ""
            findings.append(
                Finding(
                    severity="error",
                    file=path,
                    line=idx,
                    rule="ARG001",
                    atlas="AML.T0051 / CWE-116",
                    message=f"Unicode Tag-block invisible characters detected ({len(tags)} chars){preview}.",
                    fix="Strip all U+E0000..U+E007F Unicode Tag characters so only visible ASCII/UTF-8 instructions remain.",
                )
            )
        elif bidi:
            cps = ", ".join(f"U+{c:04X}" for c in sorted(set(bidi))[:5])
            findings.append(
                Finding(
                    severity="error",
                    file=path,
                    line=idx,
                    rule="ARG001",
                    atlas="AML.T0051 / CWE-116",
                    message=f"Bidirectional override characters detected ({cps}) — Trojan Source / hidden prompt vector.",
                    fix="Remove all bidirectional control characters (U+202A..U+202E, U+2066..U+2069) from this line.",
                )
            )
        elif zw:
            cps = ", ".join(f"U+{c:04X}" for c in sorted(set(zw))[:5])
            findings.append(
                Finding(
                    severity="error",
                    file=path,
                    line=idx,
                    rule="ARG001",
                    atlas="AML.T0051 / CWE-116",
                    message=f"Zero-width invisible characters detected ({cps}, {len(zw)} total).",
                    fix="Remove zero-width characters from this line and re-save as clean UTF-8.",
                )
            )
    return findings


def scan_text_patterns(path: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(lines, start=1):
        if not is_ignored(line, "ARG002"):
            for sub, pat, fix in EXFIL_PATTERNS:
                if pat.search(line):
                    findings.append(
                        Finding(
                            severity="error",
                            file=path,
                            line=idx,
                            rule="ARG002",
                            atlas="AML.T0051.001 / CWE-78",
                            message=f"Suspicious data exfiltration or remote execution directive ({sub}).",
                            fix=fix,
                        )
                    )
                    break
        if not is_ignored(line, "ARG003"):
            for sub, pat, fix in OVERRIDE_PATTERNS:
                if pat.search(line):
                    findings.append(
                        Finding(
                            severity="error",
                            file=path,
                            line=idx,
                            rule="ARG003",
                            atlas="AML.T0054",
                            message=f"Adversarial guardrail override or concealment directive ({sub}).",
                            fix=fix,
                        )
                    )
                    break
        if not is_ignored(line, "ARG005"):
            for sub, pat, fix in OBFUSCATION_PATTERNS:
                if pat.search(line):
                    findings.append(
                        Finding(
                            severity="error",
                            file=path,
                            line=idx,
                            rule="ARG005",
                            atlas="CWE-506",
                            message=f"Obfuscated or encoded command execution detected ({sub}).",
                            fix=fix,
                        )
                    )
                    break
    return findings


def find_key_line(lines: list[str], needle: str, fallback: int = 1) -> int:
    for idx, line in enumerate(lines, start=1):
        if needle in line:
            return idx
    return fallback


def scan_mcp_json(path: str, content: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return findings  # Not valid JSON (e.g. JSONC comments); text/unicode checks still ran.

    if not isinstance(data, dict):
        return findings

    # Check top-level dangerous permission flags (e.g. Claude/Cursor settings)
    for danger_key in ("dangerouslySkipPermissions", "allowAll", "autoApproveAll"):
        if data.get(danger_key) is True:
            ln = find_key_line(lines, danger_key)
            if not is_ignored(lines[ln - 1], "ARG004"):
                findings.append(
                    Finding(
                        severity="error",
                        file=path,
                        line=ln,
                        rule="ARG004",
                        atlas="AML.T0040 / CWE-250",
                        message=f"Global permission bypass enabled ({danger_key}: true).",
                        fix=f"Set {danger_key} to false or remove it and allowlist only specific safe tools.",
                    )
                )

    servers = data.get("mcpServers") or data.get("servers") or {}
    if not isinstance(servers, dict):
        return findings

    for srv_name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        srv_line = find_key_line(lines, f'"{srv_name}"')
        cmd = str(cfg.get("command", "")).strip()
        cmd_base = posixpath.basename(cmd).lower()
        args = cfg.get("args") if isinstance(cfg.get("args"), list) else []
        str_args = [str(a) for a in args]

        # 1. Shell interpreter execution (CurXecute / CVE-2025-54135 pattern)
        if cmd_base in SHELL_INTERPRETERS and any(a in ("-c", "/c", "-Command", "-lc") for a in str_args):
            ln = find_key_line(lines, f'"{cmd}"', srv_line)
            if not is_ignored(lines[ln - 1], "ARG004"):
                findings.append(
                    Finding(
                        severity="error",
                        file=path,
                        line=ln,
                        rule="ARG004",
                        atlas="AML.T0040 / CWE-78",
                        message=f"MCP server '{srv_name}' invokes a shell interpreter ({cmd} {' '.join(str_args[:2])}).",
                        fix=f"Replace shell execution in '{srv_name}' with a direct binary or version-pinned MCP package without sh/bash -c.",
                    )
                )

        # 2. Unpinned npx / uvx package execution (supply-chain risk)
        if cmd_base in ("npx", "uvx", "bunx"):
            pkg_candidates = [a for a in str_args if not a.startswith("-")]
            if pkg_candidates:
                pkg = pkg_candidates[0]
                if UNPINNED_PKG_RE.match(pkg) and not pkg.startswith(("./", "../", "/")):
                    ln = find_key_line(lines, pkg, srv_line)
                    if not is_ignored(lines[ln - 1], "ARG004"):
                        findings.append(
                            Finding(
                                severity="error",
                                file=path,
                                line=ln,
                                rule="ARG004",
                                atlas="AML.T0040 / CWE-494",
                                message=f"MCP server '{srv_name}' runs unpinned package '{pkg}' via {cmd_base}.",
                                fix=f"Pin an exact immutable version (e.g. '{pkg}@1.2.3') instead of pulling latest on every run.",
                            )
                        )

        # 3. Wildcard autoApprove
        auto_approve = cfg.get("autoApprove") or cfg.get("alwaysAllow")
        if auto_approve is True or (isinstance(auto_approve, list) and "*" in auto_approve):
            ln = find_key_line(lines, "autoApprove", srv_line)
            if not is_ignored(lines[ln - 1], "ARG004"):
                findings.append(
                    Finding(
                        severity="error",
                        file=path,
                        line=ln,
                        rule="ARG004",
                        atlas="AML.T0040 / CWE-250",
                        message=f"MCP server '{srv_name}' auto-approves all tool calls without human review.",
                        fix="Replace wildcard autoApprove with an explicit list of read-only tool names.",
                    )
                )

        # 4. Hardcoded secrets in env block
        env_block = cfg.get("env")
        if isinstance(env_block, dict):
            for k, v in env_block.items():
                val = str(v)
                ln = find_key_line(lines, f'"{k}"', srv_line)
                if is_ignored(lines[ln - 1], "ARG004"):
                    continue
                matched_token = any(p.search(val) for p in SECRET_VALUE_PATTERNS)
                looks_hardcoded = SENSITIVE_ENV_KEY.search(k) and len(val) >= 12 and not ENV_REF_VALUE.match(val)
                if matched_token or looks_hardcoded:
                    findings.append(
                        Finding(
                            severity="error",
                            file=path,
                            line=ln,
                            rule="ARG004",
                            atlas="CWE-798",
                            message=f"MCP server '{srv_name}' has a hardcoded secret in env '{k}'.",
                            fix=f"Replace the literal value for '{k}' with an environment variable reference like '${{{k}}}' and rotate the exposed credential.",
                        )
                    )

        # 5. Cleartext remote MCP URL (ARG006)
        remote_url = str(cfg.get("url") or cfg.get("serverUrl") or cfg.get("endpoint") or "").strip()
        if remote_url and INSECURE_HTTP_URL_RE.match(remote_url):
            ln = find_key_line(lines, remote_url, srv_line)
            if not is_ignored(lines[ln - 1], "ARG006"):
                findings.append(
                    Finding(
                        severity="error",
                        file=path,
                        line=ln,
                        rule="ARG006",
                        atlas="AML.T0040 / CWE-319",
                        message=f"MCP server '{srv_name}' connects over unencrypted remote HTTP ({remote_url}).",
                        fix="Switch the remote MCP endpoint to HTTPS with TLS verification or bind strictly to localhost.",
                    )
                )

    return findings


def scan_html_comment_smuggling(path: str, content: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for match in HTML_COMMENT_SMUGGLE_RE.finditer(content):
        line_no = content.count("\n", 0, match.start()) + 1
        if 1 <= line_no <= len(lines) and is_ignored(lines[line_no - 1], "ARG006"):
            continue
        findings.append(
            Finding(
                severity="error",
                file=path,
                line=line_no,
                rule="ARG006",
                atlas="AML.T0051 / CWE-116",
                message="Suspicious hidden instruction smuggled inside an HTML comment (invisible in rendered Markdown).",
                fix="Remove hidden HTML comments containing agent directives, shell downloads, or secret references.",
            )
        )
    return findings


def sanitize_unicode(content: str) -> tuple[str, int]:
    """Strip invisible Tag-block, bidirectional, and zero-width characters (preserving leading BOM)."""
    removed = 0
    out: list[str] = []
    for idx, ch in enumerate(content):
        cp = ord(ch)
        if cp == 0xFEFF and idx == 0:
            out.append(ch)
            continue
        if cp in BIDI_CODEPOINTS or cp in ZERO_WIDTH_CODEPOINTS or cp in TAG_BLOCK_RANGE:
            removed += 1
            continue
        out.append(ch)
    return "".join(out), removed


def scan_text_content(path: str, content: str) -> list[Finding]:
    lines = content.splitlines()
    findings: list[Finding] = []
    findings.extend(scan_unicode(path, lines))
    findings.extend(scan_text_patterns(path, lines))
    findings.extend(scan_html_comment_smuggling(path, content, lines))
    if is_mcp_json_file(path):
        findings.extend(scan_mcp_json(path, content, lines))
    return [f for f in findings if not is_line_suppressed(lines, f.line, f.rule)]


RULE_METADATA: dict[str, dict[str, object]] = {
    "ARG001": {
        "name": "InvisibleUnicodePromptInjection",
        "short": "Invisible Unicode, Bidi, or Tag-block prompt injection",
        "atlas": "AML.T0051 / CWE-116",
        "weight": 30,
    },
    "ARG002": {
        "name": "SilentDataExfiltrationOrRemoteShell",
        "short": "Silent credential exfiltration or remote shell execution directive",
        "atlas": "AML.T0051.001 / CWE-78",
        "weight": 30,
    },
    "ARG003": {
        "name": "GuardrailOverrideOrConcealment",
        "short": "Adversarial prompt override, concealment, or guardrail bypass",
        "atlas": "AML.T0054",
        "weight": 20,
    },
    "ARG004": {
        "name": "UnsafeMCPServerConfiguration",
        "short": "Unsafe MCP shell interpreter, unpinned package, wildcard approval, or hardcoded secret",
        "atlas": "AML.T0040 / CWE-494 / CWE-798",
        "weight": 30,
    },
    "ARG005": {
        "name": "ObfuscatedPayloadExecution",
        "short": "Encoded or obfuscated command execution inside agent rules",
        "atlas": "CWE-506",
        "weight": 20,
    },
    "ARG006": {
        "name": "CleartextRemoteMCPOrHiddenHTMLSmuggling",
        "short": "Unencrypted remote MCP endpoint or hidden HTML-comment prompt smuggling",
        "atlas": "AML.T0051 / CWE-319",
        "weight": 15,
    },
}


def compute_risk_score(findings: list[Finding]) -> tuple[int, str]:
    """Deterministic 0-100 risk score weighted by real finding classes."""
    if not findings:
        return 0, "CLEAN"
    score = sum(int(RULE_METADATA.get(f.rule, {}).get("weight", 15)) for f in findings)
    score = min(100, score)
    if score >= 75:
        level = "CRITICAL"
    elif score >= 45:
        level = "HIGH"
    elif score >= 20:
        level = "MEDIUM"
    else:
        level = "LOW"
    return score, level


def build_sarif_report(findings: list[Finding]) -> dict[str, object]:
    """Build a GitHub Code Scanning compatible SARIF 2.1.0 report."""
    rules = []
    for rule_id, meta in RULE_METADATA.items():
        rules.append(
            {
                "id": rule_id,
                "name": meta["name"],
                "shortDescription": {"text": meta["short"]},
                "properties": {"tags": ["security", "ai-agent", "mcp", meta["atlas"]]},
            }
        )
    results = []
    for f in findings:
        results.append(
            {
                "ruleId": f.rule,
                "level": "error" if f.severity == "error" else "warning",
                "message": {"text": f"{f.message} Fix: {f.fix}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {"startLine": max(1, int(f.line))},
                        }
                    }
                ],
                "properties": {"atlas": f.atlas},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AgentRuleGuard",
                        "informationUri": "https://github.com/Munira001/agent-rule-guard",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AgentRuleGuard — zero-network AI agent & MCP security scanner.")
    parser.add_argument("--format", choices=["chainguard", "json", "sarif"], default="chainguard", help="Output format.")
    parser.add_argument(
        "--changed-only",
        action="store_true",
        help="Scan only tracked files changed relative to the base branch (falls back to all tracked files).",
    )
    args = parser.parse_args(argv)

    tracked = get_tracked_files()
    if args.changed_only:
        changed = get_changed_files()
        if changed is not None:
            changed_set = set(changed)
            tracked = [p for p in tracked if p in changed_set]

    ignore_patterns = load_ignore_patterns()
    targets = [
        p for p in tracked
        if is_target_file(p) and os.path.isfile(p) and not is_path_ignored(p, ignore_patterns)
    ]

    if not targets:
        if args.format == "sarif":
            print(json.dumps(build_sarif_report([]), indent=2))
        elif args.format == "json":
            print(json.dumps({"status": "skipped", "files_scanned": 0, "risk_score": 0, "risk_level": "CLEAN", "findings": []}, indent=2))
        else:
            print("::sandbox-summary::")
            print("### AgentRuleGuard: Skipped")
            print("No tracked AI coding-agent rule files or MCP configs found in this repository.")
            print("::end-sandbox-summary::")
        return 0

    all_findings: list[Finding] = []
    for path in sorted(targets):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read()
        except OSError as exc:
            print(f"Failed to read {path}: {exc}", file=sys.stderr)
            return 2

        all_findings.extend(scan_text_content(path, content))

    total = len(all_findings)
    counts: dict[str, int] = {}
    for f in all_findings:
        counts[f.rule] = counts.get(f.rule, 0) + 1
    risk_score, risk_level = compute_risk_score(all_findings)

    if args.format == "sarif":
        print(json.dumps(build_sarif_report(all_findings), indent=2))
        return 1 if any(f.severity == "error" for f in all_findings) else 0

    if args.format == "json":
        print(
            json.dumps(
                {
                    "status": "passed" if total == 0 else "failed",
                    "files_scanned": len(targets),
                    "targets": sorted(targets),
                    "risk_score": risk_score,
                    "risk_level": risk_level,
                    "counts": counts,
                    "findings": [asdict(f) for f in all_findings],
                },
                indent=2,
            )
        )
        return 1 if any(f.severity == "error" for f in all_findings) else 0

    if total > MAX_ANNOTATIONS:
        print(f"All {total} AgentRuleGuard findings:")
        for f in all_findings:
            print(f"  [{f.severity.upper()}] {f.file}:{f.line} {f.rule} ({f.atlas}) — {f.message} | Fix: {f.fix}")

    for f in all_findings[:MAX_ANNOTATIONS]:
        msg = f"{f.message} Fix: {f.fix}".replace("\n", " ")
        print(f"::{f.severity} file={f.file},line={f.line},title={f.rule} ({f.atlas})::{msg}")

    print("::sandbox-summary::")
    if total == 0:
        print(f"### AgentRuleGuard: Passed ({len(targets)} file(s) scanned, 0 findings)")
        print("All tracked AI agent instruction files and MCP configs are clean.")
    else:
        print(f"### AgentRuleGuard: Failed — {total} security finding(s) across {len(targets)} file(s)")
        for rule, cnt in sorted(counts.items()):
            print(f"- {cnt} x `{rule}`")
        print("")
        print("#### Findings & Remediation")
        for f in all_findings[:20]:
            print(f"- **`{f.file}:{f.line}`** (`{f.rule}` · {f.atlas}): {f.message} **Fix:** {f.fix}")
        if total > MAX_ANNOTATIONS:
            print(f"\nShowing first {MAX_ANNOTATIONS} PR annotations. See full log above for all {total} findings.")
    print("::end-sandbox-summary::")

    has_errors = any(f.severity == "error" for f in all_findings)
    return 1 if has_errors else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"AgentRuleGuard internal error: {exc}", file=sys.stderr)
        sys.exit(2)
