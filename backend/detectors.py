#!/usr/bin/env python3
"""
Detection architectures for PhishGuard Local:
  1. Baseline A: HeuristicBaselineDetector (SpamAssassin-style weighted rules)
  2. Baseline B: MultilingualTFIDFDetector (pure-Python TF-IDF + Logistic Regression)
  3. Proposed C: PhishGuardHybridDetector (URL lexical entropy + sender/header
                 alignment + general trilingual cues + TF-IDF +
                 optional local Ollama 1B-3B SLM fusion)

All inference runs 100% locally with zero outbound internet calls.
"""

from __future__ import annotations

import math
import os
import re
import time
from collections import Counter
from typing import Any

from backend.url_entropy import extract_email_features
from backend.slm import check_ollama_status, query_ollama_local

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
    (r"\bparol[ăa]\b|\bblocat\b|\bsuspendat\b|\bcard\b", 0.22, "keyword_ro"),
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

        # Same sender and URL parsing as the hybrid, without entropy weights.
        features = extract_email_features(email)
        sender = features["sender"]
        for present, weight, label in (
            (sender["mismatch"], .30, "reply_to_mismatch"),
            (sender["spf"] in {"fail", "softfail"}, .24, "spf"),
            (sender["dmarc"] == "fail", .28, "dmarc"),
            (features["has_punycode"], .32, "idn"),
            (features["has_brand_spoof"], .36, "brand_mismatch"),
            (any(u["is_suspicious_tld"] for u in features["urls"]) or
             any(f.startswith("sender_suspicious_tld:") for f in sender["flags"]), .20, "tld"),
            (features["has_shortener"] and "url_shortener" not in reasons, .25, "url_shortener"),
            (features["attachments"]["risk_score"] >= .55 and "risky_attachment" not in reasons,
             .30, "risky_attachment"),
        ):
            if present:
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

# Single general concepts, one contribution per family. No template allowlist.
CUES = {
    "pressure": (.24, r"\b(?:urgent|immediately|expire\w*|imediat|expir\w*|срочн\w*|немедленно|истека\w*)\b"),
    "secrets": (.30, r"\b(?:password\w*|credentials?|pin|cvv|otp|parol\w*|logați-vă|парол\w*|код\w*)\b"),
    "finance": (.25, r"\b(?:iban|transfer\w*|payment\w*|bank\w*|pl[aă]t\w*|bancar\w*|перевод\w*|оплат\w*|реквизит\w*)\b"),
    "request": (.23, r"\b(?:enter|send|verify|confirm|submit|click|trimite\w*|introduce\w*|confirma\w*|введите|отправ\w*|подтверд\w*)\b"),
    "macros": (.30, r"\b(?:macros?|macrocom\w*|макрос\w*)\b"),
}


def entropy_alert(features):
    """Prespecified dual threshold on the SAME URL. Absence of a URL adds no flag."""
    return any(u["entropy_host"] >= 3.55 and u["entropy_path"] >= 4.05 for u in features["urls"])


def slm_verdict(output, features):
    return int(output["verdict"] == "PHISHING" or entropy_alert(features))


class PhishGuardHybridDetector:
    """
    Proposed Architecture: Fuses URL lexical entropy & structural features,
    SPF/DMARC/Reply-To alignment, attachment heuristics, trilingual lexical cues, and optional TF-IDF / local Ollama SLM score.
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

        semantic_score = 0.0
        for family, (weight, pattern) in CUES.items():
            if re.search(pattern, text, re.IGNORECASE):
                semantic_score += weight
                reasons.append({"code": "lexical_" + family, "severity": "medium",
                                "detail": f"Text cue: {family}.", "delta": round(100 * weight)})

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

        # 6. Weighted non-linear fusion (heuristic score, not calibrated)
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
        )
        if tfidf_prob is not None:
            logit += 1.65 * (tfidf_prob - 0.5)

        prob = 1.0 / (1.0 + math.exp(-max(-20.0, min(20.0, logit))))

        # 7. Optional local Ollama 1B-3B SLM refinement (strictly loopback)
        ollama_result = None
        if use_ollama:
            ollama_result = query_ollama_local(email, features, model=self.ollama_model)
            if ollama_result is not None:
                # Keep high-risk structural alerts even when the SLM disagrees.
                original = prob
                if slm_verdict(ollama_result, features):
                    prob = max(prob, 0.50)
                reasons.append({
                    "code": f"local_slm_{self.ollama_model}",
                    "severity": "high" if ollama_result["verdict"] == "PHISHING" else "safe",
                    "detail": f"Local SLM ({self.ollama_model}): {ollama_result['reason']}",
                    "delta": round((prob - original) * 100),
                })
                if entropy_alert(features):
                    reasons.append({"code": "dual_entropy", "severity": "medium", "delta": 0,
                                    "detail": "Host and path entropy both exceed the review thresholds."})
            else:
                reasons.append({"code": "slm_unavailable", "severity": "medium", "delta": 0,
                                "detail": "Local SLM unavailable. Showing the offline hybrid alone."})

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
            "privacy_guarantee": "Local scoring. Review unexpected requests through a trusted channel.",
        }
