import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch, call
from backend.detectors import entropy_alert, HeuristicBaselineDetector, PhishGuardHybridDetector
from backend.imap_gateway import quarantine
from backend.slm import messages, neutral, parse_output, query_ollama_local, training_row
from backend.storage import LocalAuditStore
from backend.train_qlora import encode, padded
from backend.url_entropy import analyze_url, analyze_sender_alignment, extract_email_features
from benchmarks.prepare import DEV, SFT, read, validated, signature, overlap
from benchmarks.run_benchmark import mcnemar, intervals, metrics
from benchmarks.sus import score


class Mailbox(unittest.TestCase):
    def mailbox(self, *statuses, caps=("UIDPLUS",)):
        client = Mock(capabilities=caps)
        client.uid.side_effect = [(status, []) for status in statuses]
        return client

    def test_failed_copy_never_deletes(self):
        c = self.mailbox("NO")
        self.assertFalse(quarantine(c,b"12","Q"))
        c.uid.assert_called_once_with("COPY", b"12", "Q")
        c.expunge.assert_not_called()

    def test_missing_uidplus_never_deletes(self):
        c = self.mailbox("OK",caps=())
        self.assertFalse(quarantine(c,b"12","Q"))
        self.assertEqual(c.uid.call_count,1)

    def test_failed_store_never_expunges(self):
        c = self.mailbox("OK","NO")
        self.assertFalse(quarantine(c,b"12","Q"))
        self.assertEqual(c.uid.call_count,2)

    def test_success_scoped_to_uid(self):
        c = self.mailbox("OK","OK","OK")
        self.assertTrue(quarantine(c,b"12","Q"))
        self.assertEqual(c.uid.call_args,call("EXPUNGE", b"12"))
        c.expunge.assert_not_called()

    def test_rollback_failed_expunge(self):
        c = self.mailbox("OK","OK","NO","OK")
        self.assertFalse(quarantine(c,b"12","Q"))
        self.assertEqual(c.uid.call_args.args[2],"-FLAGS.SILENT")


class Experiment(unittest.TestCase):
    def test_neutral_without_mutation_or_metadata(self):
        x = read(DEV)[0]
        clean = neutral(x)
        self.assertNotIn("label",clean)
        self.assertNotIn("id",clean)
        self.assertEqual(clean["headers"]["spf"],"pass")
        self.assertEqual(clean["headers"]["dmarc"],"pass")
        self.assertEqual(messages(clean),messages(x))
        self.assertEqual(x,read(DEV)[0])

    def test_same_format_and_no_hardcoded_probabilities(self):
        data = read(SFT)
        self.assertEqual([training_row(r) for r in read(DEV)],data)
        for r in data:
            self.assertEqual(set(parse_output(r["messages"][-1]["content"])),{"verdict","reason"})
        for wrong in ['{}','{"verdict":"SAFE","confidence":1}','{"verdict":"SAFE","reason":"other"}']:
            with self.assertRaises(ValueError):
                parse_output(wrong)

    def test_mask_prefix_and_padding(self):
        fake = Mock(pad_token_id=4)
        fake.apply_chat_template.side_effect = [[1,2],[1,2,3,4]]
        enc = encode(fake,read(SFT)[0])
        batch = padded([enc, {"input_ids":[1,4], "labels":[-100,4]}],4)
        self.assertEqual(batch["labels"],[[-100,-100,3,4],[-100,4,-100,-100]])
        self.assertEqual(batch["attention_mask"][1],[1,1,0,0])

    def test_training_test_overlap(self):
        with self.assertRaises(ValueError):
            validated(DEV)
        self.assertTrue(overlap(signature({"body":"Same body!"}),[signature({"body":"same BODY"})]))

    def test_ollama_stays_local(self):
        with patch("backend.slm.api") as api:
            self.assertIsNone(query_ollama_local({}, base_url="https://example.invalid"))
            self.assertIsNone(query_ollama_local({}, model="any:cloud"))
            api.assert_not_called()
            api.return_value = {"done_reason":"length"}
            self.assertIsNone(query_ollama_local({}))
            api.return_value = {"done_reason":"stop","message":{"content":'{"verdict":"SAFE","reason":"routine"}'}}
            self.assertEqual(query_ollama_local({})["verdict"],"SAFE")

    def test_entropy_same_url(self):
        low = {"urls":[{"entropy_host":4,"entropy_path":1},{"entropy_host":2,"entropy_path":5}]}
        self.assertFalse(entropy_alert(low))
        self.assertTrue(entropy_alert({"urls":[{"entropy_host":4,"entropy_path":5}]}))

    def test_statistics(self):
        y = [0,0,1,1]
        self.assertEqual(metrics(y,[1,0,1,0])["f1"],.5)
        self.assertEqual(mcnemar(y, y, y)["p"], 1)
        self.assertEqual(mcnemar(y, y, [1,1,0,0])["p"], .125)
        self.assertEqual(intervals(y,{"tfidf":y},100)["tfidf"],([1,1],[0,0]))

    def test_sus_scoring(self):
        self.assertEqual(score([5,1]*5),100)
        self.assertEqual(score([3]*10),50)
        with self.assertRaises(ValueError):
            score([])


class Safety(unittest.TestCase):
    def test_sender_alignment_once_and_ru(self):
        self.assertFalse(analyze_url("https://example.ru/")["is_suspicious_tld"])
        with patch("backend.url_entropy.analyze_sender_alignment",wraps=analyze_sender_alignment) as m:
            extract_email_features({"sender":"x@example.ru"})
            m.assert_called_once()

    def test_headers_and_no_magic_discount(self):
        self.assertEqual(HeuristicBaselineDetector().predict({"headers":{"spf":"fail","dmarc":"fail"}})["label"],1)
        d = PhishGuardHybridDetector()
        self.assertEqual(d.predict({"body":"atelier intern"})["risk_score"],d.predict({})["risk_score"])
        self.assertTrue(d.predict({"body":"logați-vă"})["reasons"])

    def test_training_closes_connection(self):
        with tempfile.TemporaryDirectory() as folder:
            db = LocalAuditStore(Path(folder)/"db.sqlite")
            conn = db._connect()
            with patch.object(db,"_connect",return_value=conn), patch.object(db,"get_training_summary"):
                db.record_training("sample","en","SAFE","SAFE")
            import sqlite3
            with self.assertRaises(sqlite3.ProgrammingError):
                conn.execute("SELECT 1")

    def test_attachment_names_not_persisted(self):
        with tempfile.TemporaryDirectory() as folder:
            db = LocalAuditStore(Path(folder)/"db.sqlite")
            data = PhishGuardHybridDetector().predict({"headers":{"attachments":["secret-name.exe"]}})
            db.record_scan(data, "test")
            self.assertNotIn("secret-name",json.dumps(db.list_scans()))

    def test_popup_has_no_html_sink(self):
        popup = (DEV.parents[1]/"browser_extension/popup.js").read_text()
        self.assertNotIn("innerHTML",popup)
        self.assertIn("textContent",popup)
