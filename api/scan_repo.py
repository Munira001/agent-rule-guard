import importlib.util
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler

_CANDIDATES = [
    os.path.join(os.path.dirname(__file__), "_guard_engine.py"),
    os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".chainguard", "scripts", "agent_rule_guard.py")),
]


def _load_guard():
    for path in _CANDIDATES:
        if os.path.isfile(path):
            spec = importlib.util.spec_from_file_location("agent_rule_guard", path)
            mod = importlib.util.module_from_spec(spec)
            assert spec and spec.loader
            sys.modules["agent_rule_guard"] = mod
            spec.loader.exec_module(mod)
            return mod
    raise RuntimeError("agent_rule_guard engine not found")


GUARD = _load_guard()
REPO_RE = re.compile(r"^(?:https?://github\.com/)?([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:/.*)?$")


def _gh_json(url: str) -> dict:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "AgentRuleGuard/1.0",
    }
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=12) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _raw_text(owner: str, repo: str, branch: str, path: str) -> str:
    encoded = urllib.parse.quote(path, safe="/")
    url = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{encoded}"
    req = urllib.request.Request(url, headers={"User-Agent": "AgentRuleGuard/1.0"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.read(250_000).decode("utf-8", errors="replace")


class handler(BaseHTTPRequestHandler):
    def _send(self, code: int, payload: dict):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self._send(200, {"ok": True})

    def do_POST(self):
        t0 = time.perf_counter()
        try:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(min(length, 64_000)).decode("utf-8", errors="replace")
            data = json.loads(raw) if raw else {}
        except Exception as exc:
            self._send(400, {"error": f"Invalid JSON payload: {exc}"})
            return

        repo_input = str(data.get("repo") or "").strip()
        m = REPO_RE.match(repo_input)
        if not m:
            self._send(400, {"error": "Enter a valid public GitHub repository (e.g. owner/repo or https://github.com/owner/repo)."})
            return

        owner, repo = m.group(1), m.group(2)
        try:
            meta = _gh_json(f"https://api.github.com/repos/{owner}/{repo}")
            branch = meta.get("default_branch") or "main"
            tree_data = _gh_json(f"https://api.github.com/repos/{owner}/{repo}/git/trees/{branch}?recursive=1")
        except urllib.error.HTTPError as exc:
            msg = "Repository not found or private." if exc.code == 404 else f"GitHub API returned HTTP {exc.code}."
            self._send(exc.code if exc.code in (403, 404) else 502, {"error": msg})
            return
        except Exception as exc:
            self._send(502, {"error": f"Failed to reach GitHub API: {exc}"})
            return

        blobs = [
            item["path"]
            for item in tree_data.get("tree", [])
            if item.get("type") == "blob" and GUARD.is_target_file(item.get("path", ""))
        ][:12]

        all_findings = []
        scanned = []
        for path in blobs:
            try:
                content = _raw_text(owner, repo, branch, path)
                scanned.append(path)
                all_findings.extend(GUARD.scan_text_content(path, content))
            except Exception:
                continue

        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        counts = {}
        for f in all_findings:
            counts[f.rule] = counts.get(f.rule, 0) + 1

        annotations = [
            f"::{f.severity} file={f.file},line={f.line},title={f.rule} ({f.atlas})::{f.message} Fix: {f.fix}".replace("\n", " ")
            for f in all_findings[: GUARD.MAX_ANNOTATIONS]
        ]

        status = "skipped" if not scanned else ("passed" if not all_findings else "failed")
        risk_score, risk_level = GUARD.compute_risk_score(all_findings)
        self._send(
            200,
            {
                "status": status,
                "repo": f"{owner}/{repo}",
                "branch": branch,
                "files_scanned": len(scanned),
                "targets": scanned,
                "latency_ms": elapsed_ms,
                "risk_score": risk_score,
                "risk_level": risk_level,
                "counts": counts,
                "findings": [asdict(f) for f in all_findings],
                "annotations": annotations,
                "sarif": GUARD.build_sarif_report(all_findings),
            },
        )
