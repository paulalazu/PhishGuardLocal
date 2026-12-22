#!/usr/bin/env python3
"""
On-premise IMAP email gateway scanner for PhishGuard Local.
Connects to an internal school/SME mail server via IMAP, scans unread messages
locally (zero external cloud AI calls), logs anonymized verdicts to SQLite,
and optionally copies high-risk messages to a Quarantine folder.

Usage:
  # Dry-run demo using the local synthetic dataset:
  python3 -m backend.imap_gateway --demo

  # Live on-premise IMAP server (credentials via env vars, never hardcoded):
  PHISHGUARD_IMAP_USER=gateway@school.edu.md \
  PHISHGUARD_IMAP_PASS='...' \
  python3 -m backend.imap_gateway --host mail.school.edu.md --port 993 --quarantine-folder Quarantine
"""

from __future__ import annotations

import argparse
import email
import imaplib
import json
import os
import re
import ssl
from email.message import Message
from pathlib import Path
from typing import Any

from backend.detectors import (
    MultilingualTFIDFDetector,
    PhishGuardHybridDetector,
    anonymize_text,
)
from backend.storage import LocalAuditStore

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_FILE = ROOT_DIR / "data" / "phishguard_dataset.jsonl"


def _extract_auth_result(auth_header: str, key: str) -> str:
    m = re.search(rf"\b{key}=(pass|fail|softfail|none|neutral)\b", auth_header or "", re.IGNORECASE)
    return m.group(1).lower() if m else "unknown"


def _parse_rfc822(raw_bytes: bytes) -> dict[str, Any]:
    msg: Message = email.message_from_bytes(raw_bytes)
    sender = str(msg.get("From", ""))
    reply_to = str(msg.get("Reply-To", sender))
    subject = str(msg.get("Subject", ""))
    auth_results = str(msg.get("Authentication-Results", ""))
    spf = _extract_auth_result(auth_results, "spf")
    dmarc = _extract_auth_result(auth_results, "dmarc")

    body_parts: list[str] = []
    attachments: list[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            fname = part.get_filename()
            ctype = part.get_content_type()
            if fname:
                attachments.append(str(fname))
            elif ctype == "text/plain":
                payload = part.get_payload(decode=True) or b""
                body_parts.append(payload.decode(part.get_content_charset() or "utf-8", errors="replace"))
    else:
        payload = msg.get_payload(decode=True) or b""
        body_parts.append(payload.decode(msg.get_content_charset() or "utf-8", errors="replace"))

    return {
        "sender": sender,
        "reply_to": reply_to,
        "subject": subject,
        "body": "\n".join(body_parts),
        "headers": {
            "spf": spf,
            "dmarc": dmarc,
            "attachments": attachments,
        },
    }


def _load_detector() -> PhishGuardHybridDetector:
    tfidf = MultilingualTFIDFDetector()
    if DATA_FILE.exists():
        rows = [json.loads(line) for line in DATA_FILE.read_text(encoding="utf-8").splitlines() if line.strip()]
        tfidf.fit(rows)
    return PhishGuardHybridDetector(tfidf_model=tfidf)


def run_demo(limit: int = 8) -> None:
    detector = _load_detector()
    store = LocalAuditStore()
    rows = [json.loads(line) for line in DATA_FILE.read_text(encoding="utf-8").splitlines() if line.strip()]
    sample = rows[:limit // 2] + [r for r in rows if r["label"] == 0][:limit // 2]
    print(f"[PhishGuard IMAP Gateway — DRY RUN] Scanning {len(sample)} sample messages locally...\n")
    for row in sample:
        res = detector.predict(row, use_ollama=False)
        store.record_scan(res, anonymize_text(row["subject"]))
        badge = "QUARANTINE" if res["recommended_action"] in {"QUARANTINE", "FLAG_REVIEW"} else "ALLOW"
        print(
            f"  [{badge:10s}] risk={res['risk_score']:3d}/100  lang={res['language']}  "
            f"latency={res['latency_ms']:.2f}ms  id={row['id']}  subject={anonymize_text(row['subject'])[:55]}"
        )
    print("\nCompleted. Results saved to local SQLite audit log (data/phishguard.db).")


def scan_imap_inbox(
    host: str,
    port: int,
    user: str,
    password: str,
    folder: str,
    quarantine_folder: str,
    use_ollama: bool,
) -> None:
    detector = _load_detector()
    store = LocalAuditStore()
    with imaplib.IMAP4_SSL(host, port, ssl_context=ssl.create_default_context()) as client:
        client.login(user, password)
        if client.select(folder)[0] != "OK":
            raise RuntimeError("Mailbox selection failed")
        status, data = client.uid("SEARCH", None, "UNSEEN", "UNDELETED")
        if status != "OK":
            print("Failed to search mailbox.")
            return
        ids = data[0].split()
        print(f"Found {len(ids)} unread message(s) in {folder}.")
        for msg_id in ids:
            status, msg_data = client.uid("FETCH", msg_id, "(BODY.PEEK[])")
            if status != "OK" or not msg_data or not isinstance(msg_data[0], tuple):
                continue
            parsed = _parse_rfc822(msg_data[0][1])
            result = detector.predict(parsed, use_ollama=use_ollama)
            store.record_scan(result, anonymize_text(parsed["subject"]))
            print(
                f"  msg={msg_id.decode()} verdict={result['verdict']} "
                f"risk={result['risk_score']} action={result['recommended_action']}"
            )
            if result["recommended_action"] == "QUARANTINE" and quarantine_folder:
                if folder.casefold() == quarantine_folder.casefold():
                    raise ValueError("Quarantine must be a different mailbox")
                quarantine(client, msg_id, quarantine_folder)


def quarantine(client, uid, folder):
    """Never run an unscoped EXPUNGE. Keep the original if UIDPLUS is absent."""
    if client.uid("COPY", uid, folder)[0] != "OK":
        print("Quarantine copy failed. Original retained.")
        return False
    if "UIDPLUS" not in client.capabilities:
        print("Copied for review. Server lacks UIDPLUS, original retained.")
        return False
    if client.uid("STORE", uid, "+FLAGS.SILENT", r"(\Deleted)")[0] != "OK":
        print("Copy succeeded. Unable to mark original.")
        return False
    if client.uid("EXPUNGE", uid)[0] != "OK":
        client.uid("STORE", uid, "-FLAGS.SILENT", r"(\Deleted)")
        print("Scoped expunge failed. Inspect both folders.")
        return False
    return True


def main() -> None:
    parser = argparse.ArgumentParser(description="PhishGuard Local IMAP Gateway Plugin")
    parser.add_argument("--demo", action="store_true", help="Run dry-run demo on local dataset")
    parser.add_argument("--host", help="On-premise IMAP host")
    parser.add_argument("--port", type=int, default=993)
    parser.add_argument("--folder", default="INBOX")
    parser.add_argument("--quarantine-folder", default="Quarantine")
    parser.add_argument("--use-ollama", action="store_true")
    args = parser.parse_args()

    if args.demo or not args.host:
        run_demo()
        return

    user = os.environ.get("PHISHGUARD_IMAP_USER", "")
    password = os.environ.get("PHISHGUARD_IMAP_PASS", "")
    if not user or not password:
        raise SystemExit("Set PHISHGUARD_IMAP_USER and PHISHGUARD_IMAP_PASS environment variables.")
    scan_imap_inbox(args.host, args.port, user, password, args.folder, args.quarantine_folder, args.use_ollama)


if __name__ == "__main__":
    main()
