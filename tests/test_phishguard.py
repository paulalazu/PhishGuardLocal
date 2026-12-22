#!/usr/bin/env python3
"""Unit and API integration tests for PhishGuard Local."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path

from backend.detectors import (
    HeuristicBaselineDetector,
    MultilingualTFIDFDetector,
    PhishGuardHybridDetector,
    anonymize_text,
    detect_language,
)
from backend.server import PhishGuardApp, calculate_roi, load_dataset, make_handler
from backend.url_entropy import (
    analyze_attachments,
    analyze_sender_alignment,
    analyze_url,
    shannon_entropy,
)


class TestFeatureExtraction(unittest.TestCase):
    def test_shannon_entropy(self) -> None:
        self.assertEqual(shannon_entropy(""), 0.0)
        self.assertEqual(shannon_entropy("aaaa"), 0.0)
        self.assertGreater(shannon_entropy("https://ma1b-verificare.xyz/login?id=883928192"), 3.8)

    def test_punycode_and_brand_spoof(self) -> None:
        res = analyze_url("https://xn--mab-tma.md/cancel/tx-5519204")
        self.assertTrue(res["is_punycode"])
        self.assertGreaterEqual(res["risk_score"], 0.4)

        spoof = analyze_url("https://ma1b-verificare.xyz/login")
        self.assertTrue(spoof["is_suspicious_tld"])
        self.assertIn("brand_spoof:maib", spoof["brand_flags"])

    def test_double_extension_attachment(self) -> None:
        att = analyze_attachments(["Factura_88421.pdf.exe"])
        self.assertGreaterEqual(att["risk_score"], 0.8)
        self.assertTrue(any("double_extension" in f for f in att["flags"]))

    def test_sender_mismatch(self) -> None:
        info = analyze_sender_alignment(
            "director@liceu.edu.md",
            "contabil.extern@gmail.com",
            spf="softfail",
            dmarc="none",
        )
        self.assertTrue(info["mismatch"])
        self.assertGreater(info["risk_score"], 0.4)

    def test_language_and_anonymization(self) -> None:
        self.assertEqual(detect_language("Срочно подтвердите ваш пароль"), "ru")
        self.assertEqual(detect_language("Vă rugăm să verificați contul dvs."), "ro")
        self.assertEqual(detect_language("Please review the schedule before Friday"), "en")

        masked = anonymize_text("Contact ion.popescu@school.md or call +373 69 123 456 card 4111 2222 3333 4444")
        self.assertNotIn("ion.popescu@", masked)
        self.assertIn("[CARD_REDACTED]", masked)
        self.assertIn("[PHONE_REDACTED]", masked)


class TestDetectorsAndROI(unittest.TestCase):
    def test_roi_40_seat_school(self) -> None:
        roi = calculate_roi({
            "seats": 40,
            "years": 3,
            "cloud_price_eur_mo": 3.5,
            "local_hardware_eur": 280,
            "setup_labor_eur": 120,
            "local_power_eur_yr": 35,
        })
        self.assertEqual(roi["cloud_total_eur"], 5040.0)
        self.assertEqual(roi["local_total_eur"], 505.0)
        self.assertEqual(roi["direct_savings_eur"], 4535.0)
        self.assertAlmostEqual(roi["direct_savings_pct"], 90.0, places=1)

    def test_hybrid_catches_ro_phish_and_clears_legit_it_notice(self) -> None:
        dataset = load_dataset()
        tfidf = MultilingualTFIDFDetector()
        tfidf.fit(dataset)
        hybrid = PhishGuardHybridDetector(tfidf_model=tfidf)

        phish = next(r for r in dataset if r["id"] == "RO-P02")
        legit = next(r for r in dataset if r["id"] == "RO-H02")
        self.assertEqual(hybrid.predict(phish)["verdict"], "PHISHING")
        self.assertEqual(hybrid.predict(legit)["verdict"], "SAFE")

        heur = HeuristicBaselineDetector()
        self.assertEqual(heur.predict(legit)["verdict"], "SAFE")


class _MockSocket:
    def __init__(self, raw_request: bytes) -> None:
        self._rfile = io.BytesIO(raw_request)
        self._wfile = io.BytesIO()

    def makefile(self, mode: str, *args, **kwargs):
        return self._rfile if "r" in mode else self._wfile

    def sendall(self, data: bytes) -> None:
        self._wfile.write(data)

    def raw_response(self) -> bytes:
        return self._wfile.getvalue()


class TestServerAPI(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "test.db"
        self.app = PhishGuardApp(db_path=self.db_path)
        self.handler_cls = make_handler(self.app)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _dispatch(self, method: str, path: str, body: bytes = b"") -> tuple[int, bytes]:
        headers = [
            f"{method} {path} HTTP/1.1",
            "Host: 127.0.0.1:8765",
            "Content-Type: application/json",
            f"Content-Length: {len(body)}",
            "Connection: close",
            "",
            "",
        ]
        raw = "\r\n".join(headers).encode("utf-8") + body
        sock = _MockSocket(raw)
        self.handler_cls(sock, ("127.0.0.1", 54321), None)
        resp = sock.raw_response()
        head, _, payload = resp.partition(b"\r\n\r\n")
        status_line = head.splitlines()[0].decode("utf-8")
        code = int(status_line.split()[1])
        return code, payload

    def _get(self, path: str) -> tuple[int, bytes]:
        return self._dispatch("GET", path)

    def _post(self, path: str, payload: dict) -> tuple[int, dict]:
        code, raw = self._dispatch("POST", path, json.dumps(payload).encode("utf-8"))
        return code, json.loads(raw.decode("utf-8"))

    def test_static_symlink_escape(self):
        from unittest.mock import patch
        root = Path(self._tmp.name)
        for folder, url in [("FRONTEND_DIR","/link"), ("DOCS_FIGURES_DIR","/figures/link")]:
            allowed = root / folder
            allowed.mkdir()
            outside = root / (folder + "_other")
            outside.mkdir()
            target = outside / "secret"
            target.write_text("private")
            (allowed / "link").symlink_to(target)
            with patch("backend.server." + folder, allowed):
                self.assertEqual(self._get(url)[0],404)

    def test_end_to_end_api(self) -> None:
        code, body = self._get("/api/health")
        self.assertEqual(code, 200)
        health = json.loads(body)
        self.assertFalse(health["external_calls"])

        # Static dashboard & SVG figure served cleanly
        self.assertEqual(self._get("/")[0], 200)
        self.assertEqual(self._get("/figures/architecture.svg")[0], 200)

        # Scan phishing email and release from quarantine
        code, res = self._post("/api/scan", {
            "sender": "security@ma1b-verificare.xyz",
            "reply_to": "help@external.top",
            "subject": "URGENT: Contul dvs. blocat",
            "body": "Confirmați parola imediat la https://ma1b-verificare.xyz/login",
            "headers": {"spf": "fail", "dmarc": "fail", "attachments": []},
        })
        self.assertEqual(code, 200)
        self.assertEqual(res["verdict"], "PHISHING")
        self.assertIn("comparison", res)
        scan_id = res["scan_id"]

        code, act = self._post(f"/api/quarantine/{scan_id}/action", {"action": "release"})
        self.assertEqual(code, 200)
        self.assertEqual(act["item"]["status"], "released")

        # Training quiz submit
        code, tr = self._post("/api/training/submit", {"scenario_id": "RO-P02", "choice": "PHISHING"})
        self.assertEqual(code, 200)
        self.assertTrue(tr["is_correct"])

        # Benchmark JSON & ROI endpoint
        self.assertEqual(self._get("/api/benchmark")[0], 200)
        code, roi = self._post("/api/roi/calculate", {"seats": 100, "years": 3})
        self.assertEqual(code, 200)
        self.assertEqual(roi["direct_savings_eur"], 5737.73)


if __name__ == "__main__":
    unittest.main()
