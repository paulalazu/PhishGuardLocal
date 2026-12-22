#!/usr/bin/env python3
"""
SQLite persistence for PhishGuard Local:
  - Anonymized scan audit log (no raw sensitive bodies stored by default)
  - Quarantine queue & human-in-the-loop review decisions
  - Employee/student security training progress
"""

from __future__ import annotations

from contextlib import closing
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "phishguard.db"


class LocalAuditStore:
    """Thread-safe local SQLite store for anonymized telemetry & human feedback."""

    def __init__(self, db_path: Path | str = DEFAULT_DB_PATH):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock, closing(self._connect()) as conn, conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at REAL NOT NULL,
                    sender_domain TEXT,
                    language TEXT,
                    subject_preview TEXT,
                    verdict TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    risk_tier TEXT NOT NULL,
                    recommended_action TEXT NOT NULL,
                    engine_mode TEXT,
                    latency_ms REAL,
                    reasons_json TEXT,
                    max_entropy REAL,
                    human_label TEXT,
                    human_reviewed_at REAL,
                    status TEXT NOT NULL DEFAULT 'active'
                );

                CREATE TABLE IF NOT EXISTS training_attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at REAL NOT NULL,
                    scenario_id TEXT NOT NULL,
                    language TEXT NOT NULL,
                    user_choice TEXT NOT NULL,
                    correct_choice TEXT NOT NULL,
                    is_correct INTEGER NOT NULL
                );
                """
            )

    def record_scan(self, result: dict[str, Any], subject_preview: str) -> int:
        sender_domain = (
            result.get("features", {}).get("sender", {}).get("sender_domain", "")
        )
        max_entropy = float(result.get("features", {}).get("max_entropy_full", 0.0))
        status = (
            "quarantined"
            if result.get("recommended_action") in {"QUARANTINE", "FLAG_REVIEW"}
            else "cleared"
        )
        with self._lock, closing(self._connect()) as conn, conn:
            cur = conn.execute(
                """
                INSERT INTO scans (
                    created_at, sender_domain, language, subject_preview,
                    verdict, risk_score, risk_tier, recommended_action,
                    engine_mode, latency_ms, reasons_json, max_entropy, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    time.time(),
                    sender_domain,
                    result.get("language", "en"),
                    subject_preview[:120],
                    result.get("verdict", "SAFE"),
                    int(result.get("risk_score", 0)),
                    result.get("risk_tier", "LOW"),
                    result.get("recommended_action", "ALLOW"),
                    result.get("engine_mode", "hybrid_local_edge"),
                    float(result.get("latency_ms", 0.0)),
                    json.dumps([{"code": r["code"], "severity": r["severity"], "delta": r["delta"]}
                                for r in result.get("reasons", [])], ensure_ascii=False),
                    max_entropy,
                    status,
                ),
            )
            return int(cur.lastrowid or 0)

    def list_scans(self, limit: int = 50, status: str | None = None) -> list[dict[str, Any]]:
        with self._lock, closing(self._connect()) as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM scans WHERE status = ? ORDER BY id DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM scans ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        out = []
        for r in rows:
            item = dict(r)
            item["reasons"] = json.loads(item.pop("reasons_json") or "[]")
            out.append(item)
        return out

    def apply_review_action(self, scan_id: int, action: str) -> dict[str, Any] | None:
        action = action.lower()
        mapping = {
            "release": ("released", "SAFE"),
            "confirm_phishing": ("blocked", "PHISHING"),
            "mark_safe": ("released", "SAFE"),
            "mark_phishing": ("blocked", "PHISHING"),
        }
        if action not in mapping:
            return None
        new_status, human_label = mapping[action]
        with self._lock, closing(self._connect()) as conn, conn:
            cur = conn.execute(
                """
                UPDATE scans
                SET status = ?, human_label = ?, human_reviewed_at = ?
                WHERE id = ?
                """,
                (new_status, human_label, time.time(), scan_id),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not row:
            return None
        item = dict(row)
        item["reasons"] = json.loads(item.pop("reasons_json") or "[]")
        return item

    def record_training(
        self,
        scenario_id: str,
        language: str,
        user_choice: str,
        correct_choice: str,
    ) -> dict[str, Any]:
        is_correct = 1 if user_choice.upper() == correct_choice.upper() else 0
        with self._lock, closing(self._connect()) as conn, conn:
            conn.execute(
                """
                INSERT INTO training_attempts (
                    created_at, scenario_id, language, user_choice, correct_choice, is_correct
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (time.time(), scenario_id, language, user_choice.upper(), correct_choice.upper(), is_correct),
            )
        return self.get_training_summary()

    def get_training_summary(self) -> dict[str, Any]:
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS total, COALESCE(SUM(is_correct), 0) AS correct FROM training_attempts"
            ).fetchone()
        total = int(row["total"]) if row else 0
        correct = int(row["correct"]) if row else 0
        return {
            "total_attempts": total,
            "correct": correct,
            "accuracy_pct": round((correct / total) * 100, 1) if total else 0.0,
        }

    def get_stats(self) -> dict[str, Any]:
        with self._lock, closing(self._connect()) as conn:
            totals = conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN verdict = 'PHISHING' THEN 1 ELSE 0 END) AS flagged,
                    SUM(CASE WHEN status = 'quarantined' THEN 1 ELSE 0 END) AS quarantined,
                    SUM(CASE WHEN status = 'blocked' THEN 1 ELSE 0 END) AS blocked,
                    SUM(CASE WHEN status = 'released' THEN 1 ELSE 0 END) AS released,
                    AVG(latency_ms) AS avg_latency
                FROM scans
                """
            ).fetchone()
            lang_rows = conn.execute(
                "SELECT language, COUNT(*) AS cnt FROM scans GROUP BY language"
            ).fetchall()
        by_lang = {r["language"]: int(r["cnt"]) for r in lang_rows}
        total = int(totals["total"] or 0)
        flagged = int(totals["flagged"] or 0)
        return {
            "total_scans": total,
            "phishing_detected": flagged,
            "safe_cleared": total - flagged,
            "quarantine_pending": int(totals["quarantined"] or 0),
            "confirmed_blocked": int(totals["blocked"] or 0),
            "human_released": int(totals["released"] or 0),
            "avg_latency_ms": round(float(totals["avg_latency"] or 0.0), 3),
            "by_language": by_lang,
            "training": self.get_training_summary(),
        }
