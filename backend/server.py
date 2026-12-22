#!/usr/bin/env python3
"""
PhishGuard Local — Zero-dependency HTTP JSON API + Static Dashboard Server.
Runs strictly on loopback (127.0.0.1:8765) with zero external internet calls.
"""

from __future__ import annotations

import json
import mimetypes
import re
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from backend.detectors import (
    HeuristicBaselineDetector,
    MultilingualTFIDFDetector,
    PhishGuardHybridDetector,
    anonymize_text,
    check_ollama_status,
)
from backend.storage import LocalAuditStore

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_FILE = ROOT_DIR / "data" / "phishguard_dataset.jsonl"
BENCHMARK_FILE = ROOT_DIR / "benchmarks" / "results.json"
FRONTEND_DIR = ROOT_DIR / "frontend"
DOCS_FIGURES_DIR = ROOT_DIR / "docs" / "figures"

HOST = "127.0.0.1"
PORT = 8765


def load_dataset(path: Path = DATA_FILE) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def calculate_roi(params: dict[str, Any]) -> dict[str, Any]:
    """
    Economic Benefit calculator (MoldSEF 30-point criterion).
    All pricing benchmarks are documented in docs/ECONOMIC_ROI_ANALYSIS.md.
    """
    seats = max(1, int(params.get("seats", 40)))
    years = max(1, min(10, int(params.get("years", 3))))
    cloud_price_per_seat_mo = float(params.get("cloud_price_eur_mo", 1.73))  # Plan 1, annual Irish list
    local_hardware_eur = float(params.get("local_hardware_eur", 280.0))     # Mini-PC / reused server
    local_power_eur_yr = float(params.get("local_power_eur_yr", 30.09))      # ~15W 24/7 in Moldova
    setup_labor_eur = float(params.get("setup_labor_eur", 120.0))           # One-time deployment

    annual_cloud_cost = seats * cloud_price_per_seat_mo * 12.0
    total_cloud_cost = annual_cloud_cost * years

    local_capex = local_hardware_eur + setup_labor_eur
    total_local_cost = local_capex + (local_power_eur_yr * years)

    savings_eur = total_cloud_cost - total_local_cost
    savings_pct = (savings_eur / total_cloud_cost * 100.0) if total_cloud_cost > 0 else 0.0
    roi_pct = (savings_eur / total_local_cost * 100.0) if total_local_cost > 0 else 0.0
    monthly_savings = annual_cloud_cost / 12.0 - local_power_eur_yr / 12.0
    payback_months = (local_capex / monthly_savings) if monthly_savings > 0 else 0.0

    # Only count incident savings if explicitly supplied.
    breach_risk_avoided_yr = float(params.get("annual_incident_avoided_eur", 0.0))

    return {
        "inputs": {
            "seats": seats,
            "years": years,
            "cloud_price_eur_mo": cloud_price_per_seat_mo,
            "local_hardware_eur": local_hardware_eur,
            "local_power_eur_yr": local_power_eur_yr,
            "setup_labor_eur": setup_labor_eur,
            "annual_incident_avoided_eur": breach_risk_avoided_yr,
        },
        "cloud_annual_eur": round(annual_cloud_cost, 2),
        "cloud_total_eur": round(total_cloud_cost, 2),
        "local_capex_eur": round(local_capex, 2),
        "local_annual_opex_eur": round(local_power_eur_yr, 2),
        "local_total_eur": round(total_local_cost, 2),
        "direct_savings_eur": round(savings_eur, 2),
        "direct_savings_pct": round(savings_pct, 1),
        "roi_pct": round(roi_pct, 1),
        "payback_months": round(payback_months, 1) if payback_months is not None else None,
        "combined_savings_with_risk_eur": round(savings_eur + breach_risk_avoided_yr * years, 2),
        "year_by_year": [
            {
                "year": y,
                "cloud_cumulative_eur": round(annual_cloud_cost * y, 2),
                "local_cumulative_eur": round(local_capex + local_power_eur_yr * y, 2),
            }
            for y in range(1, years + 1)
        ],
    }


def _build_training_scenarios(dataset: list[dict[str, Any]]) -> list[dict[str, Any]]:
    wanted = [
        "RO-P02", "RO-H02", "RO-P07", "RO-H03",
        "RU-P05", "RU-H02", "RU-P17", "RU-H17",
        "EN-P03", "EN-H02", "EN-P09", "EN-H04",
    ]
    by_id = {row["id"]: row for row in dataset}
    scenarios: list[dict[str, Any]] = []
    for eid in wanted:
        row = by_id.get(eid)
        if not row:
            continue
        tip = (
            "Notice the mismatch/spoof/lure indicators in sender domain, Reply-To, SPF/DMARC, or attachment."
            if row["label"] == 1
            else "Official domain with pass SPF/DMARC and no credential harvest or urgent payment demand."
        )
        scenarios.append({
            "id": row["id"],
            "language": row["language"],
            "category": row["category"],
            "difficulty": row["difficulty"],
            "sender": row["sender"],
            "reply_to": row["reply_to"],
            "subject": row["subject"],
            "body": row["body"],
            "headers": row["headers"],
            "correct_verdict": "PHISHING" if row["label"] == 1 else "SAFE",
            "learning_tip": tip,
        })
    return scenarios


class PhishGuardApp:
    """Shared application state initialized once at server startup."""

    def __init__(self, db_path: Path | None = None):
        self.dataset = load_dataset()
        self.store = LocalAuditStore(db_path) if db_path else LocalAuditStore()
        self.heuristic = HeuristicBaselineDetector()
        self.tfidf = MultilingualTFIDFDetector()
        if self.dataset:
            self.tfidf.fit(self.dataset)
        self.hybrid = PhishGuardHybridDetector(tfidf_model=self.tfidf)
        self.training_scenarios = _build_training_scenarios(self.dataset)

    def scan_email(self, payload: dict[str, Any]) -> dict[str, Any]:
        email = {
            "sender": str(payload.get("sender", "")).strip(),
            "reply_to": str(payload.get("reply_to", payload.get("sender", ""))).strip(),
            "subject": str(payload.get("subject", "")).strip(),
            "body": str(payload.get("body", "")).strip(),
            "headers": {
                "spf": str((payload.get("headers") or {}).get("spf", payload.get("spf", "unknown"))).lower(),
                "dmarc": str((payload.get("headers") or {}).get("dmarc", payload.get("dmarc", "unknown"))).lower(),
                "attachments": [
                    str(a).strip()
                    for a in ((payload.get("headers") or {}).get("attachments", payload.get("attachments", [])) or [])
                    if str(a).strip()
                ],
            },
        }
        use_ollama = bool(payload.get("use_ollama", False))
        persist = bool(payload.get("persist", True))

        primary = self.hybrid.predict(email, use_ollama=use_ollama)
        compare = {
            "baseline_heuristic": self.heuristic.predict(email),
            "baseline_tfidf": self.tfidf.predict(email),
            "phishguard_hybrid": {
                "model": primary["model"],
                "model_name": primary["model_name"],
                "probability": primary["probability"],
                "risk_score": primary["risk_score"],
                "verdict": primary["verdict"],
                "latency_ms": primary["latency_ms"],
            },
        }
        primary["comparison"] = compare
        if persist:
            scan_id = self.store.record_scan(primary, anonymize_text(email["subject"] or "(no subject)"))
            primary["scan_id"] = scan_id
        return primary


def make_handler(app: PhishGuardApp):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            # Keep logs concise & privacy-clean (never print email contents)
            return

        def _allowed(self) -> bool:
            host = self.headers.get("Host", "")
            origin = self.headers.get("Origin", "")
            return host in {"127.0.0.1:8765", "localhost:8765"} and (
                not origin or origin in {"http://127.0.0.1:8765", "http://localhost:8765"}
                or bool(re.fullmatch(r"chrome-extension://[a-p]{32}", origin)))

        def _set_cors(self) -> None:
            if self._allowed() and self.headers.get("Origin"):
                self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
                self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")

        def _send_json(self, code: int, data: Any) -> None:
            body = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self._set_cors()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0 or length > 512_000:
                return {}
            raw = self.rfile.read(length)
            return json.loads(raw.decode("utf-8"))

        def _serve_file(self, path: Path) -> None:
            if not path.exists() or not path.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
                return
            mime, _ = mimetypes.guess_type(str(path))
            if path.suffix == ".svg":
                mime = "image/svg+xml"
            elif path.suffix == ".js":
                mime = "application/javascript; charset=utf-8"
            elif path.suffix == ".css":
                mime = "text/css; charset=utf-8"
            elif path.suffix == ".html":
                mime = "text/html; charset=utf-8"
            content = path.read_bytes()
            self.send_response(HTTPStatus.OK)
            self._set_cors()
            self.send_header("Content-Type", mime or "application/octet-stream")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)

        def do_OPTIONS(self) -> None:
            if not self._allowed():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid origin or host"})
                return
            self.send_response(HTTPStatus.NO_CONTENT)
            self._set_cors()
            self.end_headers()

        def do_GET(self) -> None:
            if not self._allowed():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid origin or host"})
                return
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path == "/api/health":
                ollama = check_ollama_status()
                self._send_json(HTTPStatus.OK, {
                    "status": "ok",
                    "app": "PhishGuard Local",
                    "version": "1.0.0",
                    "privacy_mode": "air_gapped_local",
                    "external_calls": False,
                    "dataset_size": len(app.dataset),
                    "ollama": ollama,
                })
                return

            if path == "/api/stats":
                self._send_json(HTTPStatus.OK, app.store.get_stats())
                return

            if path == "/api/history":
                limit = max(1, min(200, int((qs.get("limit") or ["50"])[0])))
                status = (qs.get("status") or [None])[0]
                self._send_json(HTTPStatus.OK, {"items": app.store.list_scans(limit=limit, status=status)})
                return

            if path == "/api/quarantine":
                self._send_json(HTTPStatus.OK, {"items": app.store.list_scans(limit=100, status="quarantined")})
                return

            if path == "/api/benchmark":
                if BENCHMARK_FILE.exists():
                    data = json.loads(BENCHMARK_FILE.read_text(encoding="utf-8"))
                    self._send_json(HTTPStatus.OK, data)
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Run benchmarks/run_benchmark.py first"})
                return

            if path == "/api/samples":
                sample_ids = [
                    "RO-P02", "RO-P07", "RO-H02", "RO-H03",
                    "RU-P05", "RU-P17", "RU-H02",
                    "EN-P03", "EN-P09", "EN-H02", "EN-H05",
                ]
                by_id = {r["id"]: r for r in app.dataset}
                samples = [by_id[i] for i in sample_ids if i in by_id]
                self._send_json(HTTPStatus.OK, {"items": samples})
                return

            if path == "/api/training/scenarios":
                lang = (qs.get("language") or ["all"])[0].lower()
                items = app.training_scenarios
                if lang in {"ro", "ru", "en"}:
                    items = [s for s in items if s["language"] == lang]
                public_items = [
                    {k: v for k, v in s.items() if k not in {"correct_verdict", "learning_tip"}}
                    for s in items
                ]
                self._send_json(HTTPStatus.OK, {
                    "items": public_items,
                    "summary": app.store.get_training_summary(),
                })
                return

            if path.startswith("/figures/"):
                rel = path.removeprefix("/figures/")
                target = (DOCS_FIGURES_DIR / rel).resolve()
                if target.is_relative_to(DOCS_FIGURES_DIR.resolve()):
                    self._serve_file(target)
                    return

            # Static frontend files
            if path in {"/", "/index.html"}:
                path = "/index.html"
            rel = path.lstrip("/")
            target = (FRONTEND_DIR / rel).resolve()
            if target.is_relative_to(FRONTEND_DIR.resolve()) and target.is_file():
                self._serve_file(target)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})

        def do_POST(self) -> None:
            if not self._allowed():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid origin or host"})
                return
            path = urlparse(self.path).path
            try:
                payload = self._read_json()
                if not isinstance(payload, dict) or self.headers.get_content_type() != "application/json":
                    raise ValueError()
                headers = payload.get("headers") or {}
                if not isinstance(headers, dict) or not isinstance(headers.get("attachments", payload.get("attachments", [])), list):
                    raise ValueError()
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON payload"})
                return

            if path == "/api/scan":
                if not payload.get("subject") and not payload.get("body"):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Provide at least subject or body"})
                    return
                res = app.scan_email(payload)
                self._send_json(HTTPStatus.OK, res)
                return

            m = re.match(r"^/api/quarantine/(\d+)/action$", path)
            if m:
                scan_id = int(m.group(1))
                action = str(payload.get("action", "")).strip()
                updated = app.store.apply_review_action(scan_id, action)
                if not updated:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid scan id or action"})
                    return
                self._send_json(HTTPStatus.OK, {"item": updated, "stats": app.store.get_stats()})
                return

            if path == "/api/training/submit":
                scenario_id = str(payload.get("scenario_id", ""))
                choice = str(payload.get("choice", "")).upper()
                scenario = next((s for s in app.training_scenarios if s["id"] == scenario_id), None)
                if not scenario or choice not in {"PHISHING", "SAFE"}:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid scenario_id or choice"})
                    return
                correct = scenario["correct_verdict"]
                summary = app.store.record_training(scenario_id, scenario["language"], choice, correct)
                self._send_json(HTTPStatus.OK, {
                    "scenario_id": scenario_id,
                    "is_correct": choice == correct,
                    "correct_verdict": correct,
                    "learning_tip": scenario["learning_tip"],
                    "summary": summary,
                })
                return

            if path == "/api/roi/calculate":
                try:
                    self._send_json(HTTPStatus.OK, calculate_roi(payload))
                except (ValueError, TypeError):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid ROI numeric input"})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})

    return Handler


def main() -> None:
    app = PhishGuardApp()
    server = ThreadingHTTPServer((HOST, PORT), make_handler(app))
    print(f"PhishGuard Local running strictly offline at http://{HOST}:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down PhishGuard Local...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
