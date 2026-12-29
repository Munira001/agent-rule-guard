import importlib.util
import json
import os
import sys
import time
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


def build_annotations(findings):
    lines = []
    for f in findings[: GUARD.MAX_ANNOTATIONS]:
        msg = f"{f.message} Fix: {f.fix}".replace("\n", " ")
        lines.append(f"::{f.severity} file={f.file},line={f.line},title={f.rule} ({f.atlas})::{msg}")
    return lines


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
            raw = self.rfile.read(min(length, 512_000)).decode("utf-8", errors="replace")
            data = json.loads(raw) if raw else {}
        except Exception as exc:
            self._send(400, {"error": f"Invalid JSON payload: {exc}"})
            return

        filename = str(data.get("filename") or ".cursorrules").strip() or ".cursorrules"
        content = str(data.get("content") or "")
        do_sanitize = bool(data.get("sanitize", False))

        if do_sanitize:
            cleaned, removed = GUARD.sanitize_unicode(content)
            findings = GUARD.scan_text_content(filename, cleaned)
            elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
            counts = {}
            for f in findings:
                counts[f.rule] = counts.get(f.rule, 0) + 1
            risk_score, risk_level = GUARD.compute_risk_score(findings)
            self._send(
                200,
                {
                    "status": "passed" if not findings else "failed",
                    "filename": filename,
                    "sanitized": True,
                    "removed_chars": removed,
                    "cleaned_content": cleaned,
                    "latency_ms": elapsed_ms,
                    "risk_score": risk_score,
                    "risk_level": risk_level,
                    "counts": counts,
                    "findings": [asdict(f) for f in findings],
                    "annotations": build_annotations(findings),
                    "sarif": GUARD.build_sarif_report(findings),
                },
            )
            return

        findings = GUARD.scan_text_content(filename, content)
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        counts = {}
        for f in findings:
            counts[f.rule] = counts.get(f.rule, 0) + 1
        risk_score, risk_level = GUARD.compute_risk_score(findings)

        self._send(
            200,
            {
                "status": "passed" if not findings else "failed",
                "filename": filename,
                "latency_ms": elapsed_ms,
                "risk_score": risk_score,
                "risk_level": risk_level,
                "counts": counts,
                "findings": [asdict(f) for f in findings],
                "annotations": build_annotations(findings),
                "sarif": GUARD.build_sarif_report(findings),
            },
        )
