"""Rebuild the fixed public challenge locally. Never render HTML, follow links or unpack files."""
import argparse
import hashlib
import json
import mailbox
import random
import re
import tarfile
import unicodedata
import urllib.request
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
from pathlib import Path
from backend.slm import neutral, training_row

ROOT = Path(__file__).resolve().parents[1]
PRIVATE = ROOT / "private"
TEST = PRIVATE / "public.jsonl"
DEV = ROOT / "data/phishguard_dataset.jsonl"
SFT = ROOT / "data/phishguard_qlora_train.jsonl"
SOURCES = (
    ("ham.tar.bz2", "https://spamassassin.apache.org/old/publiccorpus/20030228_easy_ham.tar.bz2",
     "2b7b65904bcfcc31d2b5f51946f2d261370b257402cbbd62930b46ab83367438"),
    ("phish.mbox", "https://monkey.org/~jose/phishing/phishing-2017",
     "110fba876b38b44035bf065788952674bc68a7b6879c345a515a9ac844b1d704"),
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class TextOnly(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []
        self.skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("style", "script"):
            self.skip += 1
        if not self.skip and tag == "a":
            url = dict(attrs).get("href") or ""
            if url.lower().startswith(("https://", "http://")):
                self.parts.append(url)

    def handle_endtag(self, tag):
        if tag in ("style", "script"):
            self.skip = max(0, self.skip - 1)

    def handle_data(self, data):
        if not self.skip:
            self.parts.append(data)


def parse(raw):
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    part = msg.get_body(preferencelist=("html", "plain"))
    if not part:
        return None
    body = part.get_content(errors="replace")
    if part.get_content_type() == "text/html":
        html = TextOnly()
        html.feed(body)
        body = " ".join(html.parts)
    body = " ".join(body.split())[:480]
    if len(body) < 45 or "FOLDER INTERNAL DATA" in str(msg.get("Subject", "")):
        return None
    sender = str(msg.get("From", ""))[:90]
    return neutral({"sender": sender, "reply_to": str(msg.get("Reply-To", sender))[:90],
                    "subject": " ".join(str(msg.get("Subject", "")).split())[:140], "body": body,
                    "headers": {"attachments": [p.get_filename()[:60] for p in msg.walk() if p.get_filename()][:3]}})


def norm(s):
    return " ".join(re.findall(r"\w+", unicodedata.normalize("NFKC", s).casefold()))


def signature(row):
    body = norm(row["body"]) or norm(row["subject"])
    words = re.sub(r"\d+", "0", re.sub(r"https?://\S+", "URL", row["body"].casefold()))
    return body, set(norm(words).split())


def overlap(sig, prior):
    body, words = sig
    return any(body == old or (len(words) >= 6 and len(words & known) >= .80 * len(words | known))
               for old, known in prior)


def validated(test=TEST):
    dev, rows = read(DEV), read(test)
    if read(SFT) != [training_row(r) for r in dev]:
        raise ValueError("Training file differs from development corpus. Rebuild with data/generate_dataset.py.")
    seen = [signature(r) for r in dev]
    ids = {r["id"] for r in dev}
    if not rows or len(dev) != len(ids):
        raise ValueError("Empty test set or duplicate development IDs")
    for r in rows:
        sig = signature(r)
        if not sig[0] or r["id"] in ids or overlap(sig, seen):
            raise ValueError("Duplicate, near duplicate or train/test overlap")
        if type(r["label"]) is not int or r["label"] not in (0, 1):
            raise ValueError("Invalid label")
        ids.add(r["id"])
        seen.append(sig)
    if test.resolve() == TEST.resolve() and (len(rows) != 300 or sum(r["label"] for r in rows) != 150):
        raise ValueError("Incomplete public benchmark")
    return dev, rows


def archives(label, src):
    if label == 0:
        with tarfile.open(src, "r:bz2") as tar:
            for m in tar:
                if m.isfile() and re.match(r"easy_ham/\d+\.", m.name) and m.size <= 500_000:
                    yield tar.extractfile(m).read()
    else:
        box = mailbox.mbox(src, create=False)
        try:
            for k in box.keys():
                b = box.get_bytes(k)
                if len(b) <= 500_000:
                    yield b
        finally:
            box.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--download", action="store_true", help="Fetch two public corpus archives")
    args = ap.parse_args()
    PRIVATE.mkdir(exist_ok=True, mode=0o700)
    prior = [signature(r) for r in read(DEV)]
    rng = random.Random(1616)
    rows = []
    for label, (name, url, digest) in enumerate(SOURCES):
        src = PRIVATE / name
        if args.download and not src.exists():
            with urllib.request.urlopen(url, timeout=90) as f:
                src.write_bytes(f.read(30_000_000))
        if sha(src.read_bytes()) != digest:
            raise SystemExit(f"Unexpected archive checksum for {name}")
        emails = list(archives(label, src))
        rng.shuffle(emails)
        count = 0
        for raw in emails:
            try:
                r = parse(raw)
            except (ValueError, LookupError, UnicodeError, TypeError, AttributeError):
                continue
            if r is None or overlap(signature(r), prior):
                continue
            prior.append(signature(r))
            rows.append(dict(r, id=sha(raw)[:16], label=label, language="und"))
            count += 1
            if count == 150:
                break
        if count != 150:
            raise SystemExit("Insufficient eligible messages")
    rng.shuffle(rows)
    TEST.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")
    validated()
    print("Public test set", len(rows), sha(TEST.read_bytes()))


if __name__ == "__main__":
    main()
