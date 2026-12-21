#!/usr/bin/env python3
"""
Detection architectures for PhishGuard Local:
  1. Baseline A: HeuristicBaselineDetector (SpamAssassin-style weighted rules)
  2. Baseline B: MultilingualTFIDFDetector (pure-Python TF-IDF + Logistic Regression)
  3. Proposed C: PhishGuardHybridDetector (URL lexical entropy + sender/header
                 alignment + negation-aware trilingual semantics + TF-IDF +
                 optional local Ollama 1B-3B SLM fusion)

All inference runs 100% locally with zero outbound internet calls.
"""

from __future__ import annotations

import json
import math
import os
import re
import time
import urllib.error
import urllib.request
from collections import Counter
from typing import Any

from backend.url_entropy import extract_email_features

# ---------------------------------------------------------------------------
# Language Detection & Privacy Anonymization
# ---------------------------------------------------------------------------

CYRILLIC_RE = re.compile(r"[\u0400-\u04FF]")
RO_DIACRITIC_RE = re.compile(r"[ăâîșțĂÂÎȘȚ]")
RO_HINTS = {
    "dvs", "pentru", "vă", "contul", "bună", "ziua", "școala", "factura",
    "este", "care", "până", "rugăm", "emailul", "parola", "astăzi",
    "stimate", "urma", "salut", "mulțumesc", "coletul", "bancar",
}
TOKEN_RE = re.compile(r"[a-zA-Z0-9\u0400-\u04FFăâîșțĂÂÎȘȚ]+", re.UNICODE)

# PII masking regexes for privacy-safe audit logs
PII_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]*@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b")
PII_CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,16}\b")
PII_PHONE_RE = re.compile(r"\+?\d[\d\s\-()]{7,}\d")


def detect_language(text: str) -> str:
    """Lightweight offline language detector (ro / ru / en)."""
    if len(CYRILLIC_RE.findall(text)) >= 5:
        return "ru"
    if RO_DIACRITIC_RE.search(text):
        return "ro"
    low_tokens = set(re.findall(r"[a-z]+", text.lower()))
    if len(low_tokens & RO_HINTS) >= 2:
        return "ro"
    return "en"


def anonymize_text(text: str) -> str:
    """Mask emails, payment cards, and phone numbers before local log storage."""
    out = PII_EMAIL_RE.sub(r"\1***@\2", text or "")
    out = PII_CARD_RE.sub("[CARD_REDACTED]", out)
    out = PII_PHONE_RE.sub("[PHONE_REDACTED]", out)
    return out


# ---------------------------------------------------------------------------
# Baseline A: SpamAssassin-style Weighted Keyword/Rule Filter
# ---------------------------------------------------------------------------

BASELINE_RULES: list[tuple[str, float, str]] = [
    (r"\burgent\b|\bimmediately\b|\bsuspended\b|\baction required\b", 0.30, "urgency_en"),
    (r"\bverify your\b|\bconfirm your\b|\bpassword\b|\blog ?in\b", 0.28, "credential_en"),
    (r"\binvoice\b|\bpayment\b|\bwire transfer\b|\bcvv\b|\brefund\b", 0.24, "financial_en"),
    (r"\bwin\b|\bfree\b|\bprize\b|\bgift card\b|\bcongratulations\b", 0.26, "lure_en"),
    (r"\burgent\b|\bparola\b|\bblocat\b|\bsuspendat\b|\bcard\b", 0.22, "keyword_ro"),
    (r"\bсрочно\b|\bпароль\b|\bкарт[аыу]\b|\bзаблокирован", 0.22, "keyword_ru"),
    (r"http://", 0.14, "insecure_http"),
    (r"bit\.ly|tinyurl\.com", 0.25, "url_shortener"),
    (r"\.exe\b|\.zip\b|\.docm\b|\.xlsm\b", 0.30, "risky_attachment"),
    (r"!\s*$|!{2,}", 0.08, "exclamation_mark"),
    (r"\b\d{1,3}(?:\.\d{1,3}){3}\b", 0.28, "ip_address_url"),
    (r"click here|verificați|подтвердите", 0.18, "cta_phrase"),
]


class HeuristicBaselineDetector:
    """Traditional SpamAssassin-style rule filter (intentionally no entropy/semantics)."""

    name = "Heuristic Rules (SpamAssassin-style)"
    model_id = "baseline_heuristic"
    threshold = 0.50

    def predict(self, email: dict[str, Any]) -> dict[str, Any]:
        t0 = time.perf_counter()
        text = f"{email.get('subject', '')}\n{email.get('body', '')}"
        attachments = " ".join((email.get("headers") or {}).get("attachments") or [])
        combined = f"{text}\n{attachments}".lower()

        score = 0.0
        reasons: list[str] = []
        for pattern, weight, label in BASELINE_RULES:
            if re.search(pattern, combined, re.IGNORECASE):
                score += weight
                reasons.append(label)

        prob = min(score, 0.99)
        pred = 1 if prob >= self.threshold else 0
        latency_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "model": self.model_id,
            "model_name": self.name,
            "language": detect_language(text),
            "probability": round(prob, 4),
            "risk_score": round(prob * 100),
            "verdict": "PHISHING" if pred == 1 else "SAFE",
            "label": pred,
            "reasons": reasons,
            "latency_ms": round(latency_ms, 4),
        }


# ---------------------------------------------------------------------------
# Baseline B: Pure-Python Multilingual TF-IDF + Logistic Regression
# ---------------------------------------------------------------------------

def _tokenize_tfidf(email: dict[str, Any]) -> list[str]:
    subject = email.get("subject", "")
    body = email.get("body", "")
    raw = f"{subject} {body}".lower()
    words = TOKEN_RE.findall(raw)
    tokens: list[str] = [f"w:{w}" for w in words if len(w) >= 2]
    # Add light word bigrams
    for i in range(len(words) - 1):
        if len(words[i]) >= 2 and len(words[i + 1]) >= 2:
            tokens.append(f"bi:{words[i]}_{words[i+1]}")
    return tokens


class MultilingualTFIDFDetector:
    """Pure-Python TF-IDF vectorizer + L2-regularized Logistic Regression."""

    name = "Multilingual TF-IDF + LogReg"
    model_id = "baseline_tfidf"
    threshold = 0.50

    def __init__(self, max_features: int = 1800, lr: float = 0.65, epochs: int = 120, l2: float = 1e-3):
        self.max_features = max_features
        self.lr = lr
        self.epochs = epochs
        self.l2 = l2
        self.vocab: dict[str, int] = {}
        self.idf: dict[str, float] = {}
        self.weights: list[float] = []
        self.bias: float = 0.0
        self.trained = False

    def _vectorize(self, tokens: list[str]) -> dict[int, float]:
        counts = Counter(t for t in tokens if t in self.vocab)
        if not counts:
            return {}
        vec: dict[int, float] = {}
        norm_sq = 0.0
        for tok, cnt in counts.items():
            idx = self.vocab[tok]
            val = (1.0 + math.log(cnt)) * self.idf[tok]
            vec[idx] = val
            norm_sq += val * val
        if norm_sq > 0:
            inv = 1.0 / math.sqrt(norm_sq)
            for idx in vec:
                vec[idx] *= inv
        return vec

    @staticmethod
    def _sigmoid(z: float) -> float:
        if z >= 35:
            return 1.0
        if z <= -35:
            return 0.0
        return 1.0 / (1.0 + math.exp(-z))

    def fit(self, emails: list[dict[str, Any]]) -> None:
        docs = [_tokenize_tfidf(e) for e in emails]
        labels = [int(e["label"]) for e in emails]
        n_docs = len(docs)

        df: Counter[str] = Counter()
        for tokens in docs:
            for tok in set(tokens):
                df[tok] += 1

        # Select top features by document frequency (min_df=2 when corpus is large enough)
        min_df = 2 if n_docs >= 40 else 1
        candidates = [(tok, cnt) for tok, cnt in df.items() if cnt >= min_df]
        candidates.sort(key=lambda x: (-x[1], x[0]))
        candidates = candidates[: self.max_features]

        self.vocab = {tok: idx for idx, (tok, _) in enumerate(candidates)}
        self.idf = {tok: math.log((1.0 + n_docs) / (1.0 + cnt)) + 1.0 for tok, cnt in candidates}
        self.weights = [0.0] * len(self.vocab)
        self.bias = 0.0

        vectors = [self._vectorize(tokens) for tokens in docs]
        inv_n = 1.0 / max(n_docs, 1)

        for _ in range(self.epochs):
            grad_w: dict[int, float] = {}
            grad_b = 0.0
            for vec, y in zip(vectors, labels):
                z = self.bias + sum(self.weights[i] * v for i, v in vec.items())
                err = self._sigmoid(z) - y
                grad_b += err
                for i, v in vec.items():
                    grad_w[i] = grad_w.get(i, 0.0) + err * v
            self.bias -= self.lr * (grad_b * inv_n)
            for i in range(len(self.weights)):
                g = grad_w.get(i, 0.0) * inv_n + self.l2 * self.weights[i]
                self.weights[i] -= self.lr * g

        self.trained = True

    def predict(self, email: dict[str, Any]) -> dict[str, Any]:
        t0 = time.perf_counter()
        text = f"{email.get('subject', '')}\n{email.get('body', '')}"
        tokens = _tokenize_tfidf(email)
        vec = self._vectorize(tokens)
        z = self.bias + sum(self.weights[i] * v for i, v in vec.items())
        prob = self._sigmoid(z)
        pred = 1 if prob >= self.threshold else 0

        # Explain top positive contributors
        inv_vocab = {idx: tok for tok, idx in self.vocab.items()}
        contribs = sorted(
            ((self.weights[i] * v, inv_vocab[i]) for i, v in vec.items()),
            key=lambda x: -x[0],
        )
        reasons = [tok for val, tok in contribs[:4] if val > 0.08]
        latency_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "model": self.model_id,
            "model_name": self.name,
            "language": detect_language(text),
            "probability": round(prob, 4),
            "risk_score": round(prob * 100),
            "verdict": "PHISHING" if pred == 1 else "SAFE",
            "label": pred,
            "reasons": reasons,
            "latency_ms": round(latency_ms, 4),
        }


# ---------------------------------------------------------------------------
# Proposed C: PhishGuard Hybrid Lexical-Entropy + Trilingual Semantic Fusion
#             (+ optional local Ollama 1B-3B SLM refinement)
# ---------------------------------------------------------------------------

SEMANTIC_GROUPS: dict[str, tuple[float, list[str]]] = {
    "urgency_pressure": (
        0.24,
        [
            # EN
            r"\burgent\b", r"\bimmediately\b", r"\bwithin \d+ hours?\b", r"\bfinal notice\b",
            r"\btoday\b.*\b(before|expires|midnight)\b", r"\bsuspended\b", r"\brestricted\b",
            r"\bdeleted?\b", r"\bdisable[d]?\b", r"\bact now\b", r"\bexpires?\b",
            # RO
            r"\burgent\b", r"\bimediat\b", r"\bîn \d+ (de )?ore\b", r"\bblocat[ăe]?\b",
            r"\bsuspendat[ăe]?\b", r"\brestricționat[ăe]?\b", r"\bștears[ăe]?\b", r"\bexpiră\b",
            r"\bultim(ul)? avertisment\b", r"\bdiseară\b", r"\bîn \d+ minute\b", r"\bazi\b",
            # RU
            r"\bсрочно\b", r"\bнемедленно\b", r"\bв течение \d+ час", r"\bзаблокирован[аыо]?\b",
            r"\bограничен[аыо]?\b", r"\bудален[аыо]?\b", r"\bистекает\b", r"\bсегодня\b",
            r"\bприостановлен[аыо]?\b",
        ],
    ),
    "credential_harvest": (
        0.30,
        [
            # EN
            r"\bverify your (account|identity|password|email|card|login)\b",
            r"\benter your (password|card|cvv|pin|ssn|credentials)\b",
            r"\bconfirm your (password|pin|identity|details|bank|account)\b",
            r"\bsign in with your (corporate|work|office|email)\b",
            r"\blog ?in (with|here|immediately|now)\b",
            r"\bupdate (card|payment method|credentials|banking)\b",
            r"\bre-?enter\b.*\b(card|bank|routing|password)\b",
            # RO
            r"\bconfirmați (parola|identitatea|datele|tranzacția|codul)\b",
            r"\bintroduceți (datele|cardul|parola|numărul|codul|cvv)\b",
            r"\bautentificați-vă\b", r"\bconectați-vă cu parola\b",
            r"\bverificați identitatea\b", r"\bactivați din nou cardul\b",
            r"\bactualizați datele de autentificare\b", r"\bparola contului\b",
            r"\breconfirmați adresa\b", r"\bogați-vă\b|\blogați-vă\b",
            # RU
            r"\bподтвердите (пароль|аккаунт|личность|номер|данные|карту)\b",
            r"\bвведите (номер|пароль|cvv|корпоративный|логин|данные)\b",
            r"\bвойдите с (рабочим|корпоративным)\b", r"\bавторизуйтесь\b",
            r"\bразблокируйте счёт\b", r"\bсмените пароль\b",
        ],
    ),
    "financial_bec_lure": (
        0.28,
        [
            # EN
            r"\bgift cards?\b", r"\bredemption codes?\b", r"\bwire transfer\b",
            r"\bnew (iban|bank account|vendor)\b", r"\bconfidential\b",
            r"\bguaranteed\b.*\breturn\b|\bdouble your balance\b", r"\bcrypto\b|\bbtc\b",
            r"\bcannot take calls\b|\bstuck in a (board )?meeting\b",
            r"\bcustoms clearance\b|\bredelivery (fee|charge)\b", r"\btax refund\b",
            r"\boverdue invoice\b", r"\belectronic signature\b|\bdirect deposit failed\b",
            # RO
            r"\bvouchere digitale\b|\bcodurile pe email\b", r"\bnoul iban\b|\bnoul cont bancar\b",
            r"\bconfidențial[ăe]?\b", r"\bcâștig garantat\b|\bprofit(ul)? garantat\b",
            r"\bnu (pot răspunde|suna)\b", r"\btaxa de relivrare\b|\btaxă vamală\b",
            r"\brambursare fiscală\b", r"\brestanță factură\b", r"\bamendă neachitată\b",
            r"\bplată furnizor\b", r"\btransfer de\b", r"\bmodificare coordonate bancare\b",
            # RU
            r"\bподарочные карты\b|\bприслать коды\b", r"\bновый iban\b|\bновые? реквизиты\b|\bновый расчётный счёт\b",
            r"\bконфиденциальн", r"\bгарантированный доход\b|\bбез риска\b",
            r"\bне (могу говорить|звони)\b", r"\bтаможенный сбор\b|\bоплатите пошлину\b",
            r"\bналоговый возврат\b", r"\bзадолженность по счёту\b", r"\bнеоплаченный штраф\b",
            r"\bизменение банковских реквизитов\b",
        ],
    ),
    "macro_or_evasion_lure": (
        0.34,
        [
            r"\benable macros?\b|\benable content\b",
            r"\bactivați macrocomenzile\b",
            r"\bвключите макросы\b",
            r"\bpassword:\s*\w+|\bparola:\s*\w+|\bпароль:\s*\w+",
            r"\bquarantine\b|\bcarantina\b|\bкарантин",
            r"\bhtml file\b|\bhtml-файл\b",
        ],
    ),
}

# Negation / safety-training phrases that signal *defensive* legitimate notices
LEGIT_DEFENSIVE_PATTERNS = [
    r"\bnever ask(s|ing)? for your password\b",
    r"\bnever request your (card|cvv|pin|password)\b",
    r"\bno (action|online payment|password confirmation) is (needed|required)\b",
    r"\bcontains no login links\b",
    r"\bsign in directly through the official\b",
    r"\bnu solicităm niciodată parola\b",
    r"\bnu vă solicităm datele cardului\b",
    r"\bnu trebuie să efectuați nicio acțiune\b",
    r"\bnu include linkuri de autentificare\b",
    r"\bnu este necesară nicio plată\b",
    r"\bникогда не запрашиваем ваш пароль\b",
    r"\bникогда не просит сообщать cvv\b",
    r"\bникаких действий от вас не требуется\b",
    r"\bнет ссылок для входа\b",
    r"\bне требуются\b",
    r"\binternal workshop\b|\batelier intern\b|\bвнутренний воркшоп\b",
    r"\bpull request #\d+\b",
    r"\bfriendly reminder\b|\bmemento periodic\b|\bнапоминание о сдаче\b",
    r"\bscheduled .* maintenance\b|\bmentenanță planificată\b|\bплановое обслуживание\b",
]


def query_ollama_local(
    email: dict[str, Any],
    features: dict[str, Any],
    model: str = "qwen2.5:1.5b",
    base_url: str = "http://127.0.0.1:11434",
    timeout_s: float = 8.0,
) -> dict[str, Any] | None:
    """
    Optionally query a local Ollama SLM strictly on loopback (127.0.0.1).
    Returns None gracefully if Ollama is not running.
    """
    prompt = (
        "Classify this email as PHISHING or SAFE for a school/SME security gateway.\n"
        f"Sender: {email.get('sender', '')} | Reply-To: {email.get('reply_to', '')}\n"
        f"SPF: {features['sender']['spf']} | DMARC: {features['sender']['dmarc']}\n"
        f"Max URL Entropy: {features['max_entropy_full']} | Punycode: {features['has_punycode']}\n"
        f"Subject: {email.get('subject', '')}\n"
        f"Body: {email.get('body', '')[:800]}\n"
        'Reply ONLY with JSON: {"verdict":"PHISHING"|"SAFE","confidence":0.0-1.0,"reason":"short reason"}'
    )
    payload = json.dumps({
        "model": model,
        "prompt": prompt,
        "stream": False,
        "format": "json",
        "options": {"temperature": 0.0, "num_predict": 90},
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url}/api/generate",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            parsed = json.loads(data.get("response", "{}"))
            verdict = str(parsed.get("verdict", "")).upper()
            if verdict not in {"PHISHING", "SAFE"}:
                return None
            conf = max(0.0, min(1.0, float(parsed.get("confidence", 0.7))))
            prob = conf if verdict == "PHISHING" else (1.0 - conf)
            return {
                "model": model,
                "verdict": verdict,
                "probability": round(prob, 4),
                "reason": str(parsed.get("reason", ""))[:180],
            }
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return None


def check_ollama_status(base_url: str = "http://127.0.0.1:11434") -> dict[str, Any]:
    """Check whether a local Ollama daemon is listening on loopback."""
    try:
        with urllib.request.urlopen(f"{base_url}/api/tags", timeout=0.6) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            models = [m.get("name", "") for m in data.get("models", [])]
            return {"available": True, "endpoint": base_url, "models": models}
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return {"available": False, "endpoint": base_url, "models": []}


class PhishGuardHybridDetector:
    """
    Proposed Architecture: Fuses URL lexical entropy & structural features,
    SPF/DMARC/Reply-To alignment, attachment heuristics, negation-aware
    trilingual semantic intent, and optional TF-IDF / local Ollama SLM score.
    """

    name = "PhishGuard Hybrid (Entropy + Semantic Fusion)"
    model_id = "phishguard_hybrid"
    threshold = 0.50

    def __init__(self, tfidf_model: MultilingualTFIDFDetector | None = None):
        self.tfidf_model = tfidf_model
        self.ollama_model = os.environ.get("PHISHGUARD_OLLAMA_MODEL", "qwen2.5:1.5b")

    def predict(
        self,
        email: dict[str, Any],
        use_ollama: bool = False,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        subject = email.get("subject", "")
        body = email.get("body", "")
        text = f"{subject}\n{body}"
        lang = detect_language(text)

        features = extract_email_features(email)
        reasons: list[dict[str, Any]] = []

        # 1. Defensive / negation check (reduces false positives on security reminders)
        defensive_hits = [
            pat for pat in LEGIT_DEFENSIVE_PATTERNS if re.search(pat, text, re.IGNORECASE)
        ]
        defensive_discount = min(0.45, 0.24 * len(defensive_hits))
        if defensive_hits:
            reasons.append({
                "code": "defensive_notice_context",
                "severity": "safe",
                "detail": "Email explicitly states it never asks for secrets or requires no login action.",
                "delta": -round(defensive_discount * 100),
            })

        # 2. Semantic intent signals (RO / RU / EN)
        semantic_score = 0.0
        for group_name, (weight, patterns) in SEMANTIC_GROUPS.items():
            matched = [p for p in patterns if re.search(p, text, re.IGNORECASE)]
            if matched:
                group_contrib = weight * (1.0 if len(matched) == 1 else min(1.35, 1.0 + 0.18 * (len(matched) - 1)))
                # Suppress credential keyword false positives when defensive context & clean sender
                if defensive_hits and group_name == "credential_harvest" and features["sender"]["risk_score"] < 0.15:
                    group_contrib *= 0.2
                semantic_score += group_contrib
                reasons.append({
                    "code": f"semantic_{group_name}",
                    "severity": "high" if weight >= 0.28 else "medium",
                    "detail": f"Detected {len(matched)} trilingual {group_name.replace('_', ' ')} cue(s).",
                    "delta": round(group_contrib * 100),
                })

        # 3. URL Lexical Entropy & Structure
        url_risk = features["max_url_risk"]
        if url_risk > 0:
            reasons.append({
                "code": "url_lexical_entropy",
                "severity": "critical" if url_risk >= 0.65 else ("high" if url_risk >= 0.35 else "medium"),
                "detail": (
                    f"Max URL Shannon entropy {features['max_entropy_full']:.2f} bits/char "
                    f"(host {features['max_entropy_host']:.2f}); punycode={features['has_punycode']}, "
                    f"shortener={features['has_shortener']}, brand_spoof={features['has_brand_spoof']}."
                ),
                "delta": round(url_risk * 52),
            })

        # 4. Sender / Reply-To / SPF / DMARC Alignment
        sender_risk = features["sender"]["risk_score"]
        if sender_risk > 0:
            reasons.append({
                "code": "sender_auth_alignment",
                "severity": "critical" if sender_risk >= 0.55 else "high",
                "detail": f"Sender signals: {', '.join(features['sender']['flags'])}.",
                "delta": round(sender_risk * 48),
            })

        # 5. Dangerous Attachments
        att_risk = features["attachments"]["risk_score"]
        if att_risk > 0:
            reasons.append({
                "code": "attachment_threat",
                "severity": "critical" if att_risk >= 0.6 else "medium",
                "detail": f"Attachment flags: {', '.join(features['attachments']['flags'])}.",
                "delta": round(att_risk * 55),
            })

        # 6. Weighted non-linear fusion (raw logit space for calibrated probabilities)
        structural_score = (
            0.95 * url_risk
            + 0.90 * sender_risk
            + 0.85 * att_risk
            + (0.35 if features["has_punycode"] else 0.0)
            + (0.30 if features["has_ip_url"] else 0.0)
            + (0.28 if features["has_brand_spoof"] else 0.0)
        )

        tfidf_prob = None
        if self.tfidf_model and self.tfidf_model.trained:
            tfidf_prob = self.tfidf_model.predict(email)["probability"]

        logit = (
            -2.15
            + 3.15 * min(structural_score, 1.8)
            + 2.75 * min(semantic_score, 1.4)
            - 3.40 * defensive_discount
        )
        if tfidf_prob is not None:
            logit += 1.65 * (tfidf_prob - 0.5)

        prob = 1.0 / (1.0 + math.exp(-max(-20.0, min(20.0, logit))))

        # 7. Optional local Ollama 1B-3B SLM refinement (strictly loopback)
        ollama_result = None
        if use_ollama:
            ollama_result = query_ollama_local(email, features, model=self.ollama_model)
            if ollama_result is not None:
                prob = 0.65 * prob + 0.35 * ollama_result["probability"]
                reasons.append({
                    "code": f"local_slm_{self.ollama_model}",
                    "severity": "high" if ollama_result["verdict"] == "PHISHING" else "safe",
                    "detail": f"Local SLM ({self.ollama_model}): {ollama_result['reason']}",
                    "delta": round((ollama_result["probability"] - 0.5) * 35),
                })

        pred = 1 if prob >= self.threshold else 0
        if prob >= 0.75:
            action = "QUARANTINE"
            tier = "CRITICAL"
        elif prob >= 0.50:
            action = "FLAG_REVIEW"
            tier = "HIGH"
        elif prob >= 0.30:
            action = "WARN_USER"
            tier = "MEDIUM"
        else:
            action = "ALLOW"
            tier = "LOW"

        latency_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "model": self.model_id,
            "model_name": self.name,
            "engine_mode": "hybrid+ollama_slm" if ollama_result else "hybrid_local_edge",
            "language": lang,
            "probability": round(prob, 4),
            "risk_score": round(prob * 100),
            "risk_tier": tier,
            "verdict": "PHISHING" if pred == 1 else "SAFE",
            "recommended_action": action,
            "label": pred,
            "reasons": reasons,
            "features": features,
            "tfidf_component": tfidf_prob,
            "ollama_component": ollama_result,
            "anonymized_preview": anonymize_text(f"{subject} — {body[:160]}"),
            "latency_ms": round(latency_ms, 4),
            "privacy_guarantee": "100% local processing (zero external API calls)",
        }
