#!/usr/bin/env python3
"""
URL lexical entropy, punycode/IDN homograph, typosquatting, and attachment
risk feature extractor for PhishGuard Local.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any
from urllib.parse import urlparse

URL_REGEX = re.compile(
    r"(?:https?://|www\.)[^\s<>'\"\)\]]+",
    re.IGNORECASE,
)
IP_HOST_REGEX = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
EMAIL_REGEX = re.compile(r"([A-Za-z0-9._%+\-]+)@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})")

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "cfd", "site", "online", "info", "ru",
    "zip", "mov", "buzz", "monster", "rest", "tk", "ml", "ga", "cf", "gq",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "rb.gy", "shorturl.at", "cutt.ly",
}

FREE_EMAIL_PROVIDERS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "mail.ru",
    "yandex.ru", "proton-mail-box.net", "proton-box.top", "yahoo-sec.xyz",
    "mail-box.top", "mail-box.xyz", "mail-secure.top", "secure-mail-box.top",
}

PROTECTED_BRANDS = {
    # Moldovan / regional institutions & services
    "maib": "maib.md",
    "victoriabank": "victoriabank.md",
    "micb": "micb.md",
    "sfs": "sfs.md",
    "efactura": "efactura.sfs.md",
    "posta": "posta.md",
    "orange": "orange.md",
    "moldcell": "moldcell.md",
    "moldtelecom": "moldtelecom.md",
    "studii": "studii.md",
    "emag": "emag.ro",
    "kaufland": "kaufland.md",
    "linella": "linella.md",
    "novaposhta": "novaposhta.md",
    # Global commonly impersonated brands
    "microsoft": "microsoft.com",
    "google": "google.com",
    "paypal": "paypal.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
    "netflix": "netflix.com",
    "github": "github.com",
    "dropbox": "dropbox.com",
    "onedrive": "onedrive.live.com",
    "docusign": "docusign.com",
    "zoom": "zoom.us",
    "slack": "slack.com",
    "linkedin": "linkedin.com",
    "facebook": "facebook.com",
    "telegram": "telegram.org",
    "bankofamerica": "bankofamerica.com",
    "dhl": "dhl.com",
    "ups": "ups.com",
    "irs": "irs.gov",
    "roundcube": "roundcube.net",
}

DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta",
    ".docm", ".xlsm", ".pptm", ".iso", ".img", ".html", ".htm",
}

ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z"}

LEET_MAP = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "@": "a"})


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 4)


def levenshtein_distance(a: str, b: str) -> int:
    """Compute exact Levenshtein edit distance."""
    if len(a) < len(b):
        return levenshtein_distance(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def extract_domain(address: str) -> str:
    """Extract lowercase hostname/domain from an email address."""
    m = EMAIL_REGEX.search(address or "")
    return m.group(2).lower() if m else ""


def registered_domain(host: str) -> str:
    """Approximate registrable domain (handles .gov.md, .edu.md, .co.uk)."""
    parts = host.lower().strip(".").split(".")
    if len(parts) <= 2:
        return host.lower().strip(".")
    if parts[-2] in {"edu", "gov", "org", "ac", "co", "com"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def extract_urls(text: str) -> list[str]:
    """Extract unique URLs preserving order."""
    found = URL_REGEX.findall(text or "")
    seen: set[str] = set()
    cleaned: list[str] = []
    for raw in found:
        url = raw.rstrip(".,;:!?")
        if url.startswith("www."):
            url = "http://" + url
        if url not in seen:
            seen.add(url)
            cleaned.append(url)
    return cleaned


def _detect_brand_spoof(host: str) -> list[str]:
    flags: list[str] = []
    reg = registered_domain(host)
    normalized = host.lower().translate(LEET_MAP).replace("rn", "m")
    labels = re.split(r"[.\-_]", normalized)

    # Exact legitimate domain check
    legit_domains = set(PROTECTED_BRANDS.values())
    if reg in legit_domains:
        return []

    for brand, official in PROTECTED_BRANDS.items():
        if reg == official or host.endswith("." + official):
            continue
        # Substring/token impersonation (e.g., ma1b-verificare.xyz, paypa1-fix.site)
        if brand in normalized or (brand == "maib" and "ma1b" in host.lower()):
            flags.append(f"brand_spoof:{brand}")
            continue
        if brand == "victoriabank" and "victoriabanc" in normalized:
            flags.append("brand_spoof:victoriabank")
            continue
        # Edit-distance typosquatting on main label
        for lbl in labels:
            if len(brand) >= 4 and abs(len(lbl) - len(brand)) <= 2:
                dist = levenshtein_distance(lbl, brand)
                if 1 <= dist <= 1:
                    flags.append(f"typosquat:{brand}")
                    break
    return sorted(set(flags))


def analyze_url(url: str) -> dict[str, Any]:
    """Return lexical entropy and structural phishing signals for one URL."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    tld = host.rsplit(".", 1)[-1] if "." in host else ""

    h_full = shannon_entropy(url)
    h_host = shannon_entropy(host)
    h_path = shannon_entropy(path + ("?" + query if query else ""))

    digit_ratio = round(sum(ch.isdigit() for ch in host) / max(len(host), 1), 3)
    hyphen_count = host.count("-")
    subdomain_count = max(0, len(host.split(".")) - 2)
    is_punycode = "xn--" in host
    is_ip = bool(IP_HOST_REGEX.match(host))
    is_shortener = registered_domain(host) in SHORTENERS
    is_suspicious_tld = tld in SUSPICIOUS_TLDS
    uses_http = parsed.scheme.lower() == "http"
    has_non_ascii = any(ord(ch) > 127 for ch in host)
    brand_flags = _detect_brand_spoof(host)

    # Composite lexical risk score in [0, 1]
    score = 0.0
    if is_punycode or has_non_ascii:
        score += 0.42
    if is_ip:
        score += 0.40
    if is_shortener:
        score += 0.28
    if is_suspicious_tld:
        score += 0.28
    if brand_flags:
        score += 0.36
    if uses_http:
        score += 0.12
    if h_host >= 3.55:
        score += 0.14
    if h_path >= 4.05:
        score += 0.18
    if digit_ratio >= 0.15:
        score += 0.12
    if hyphen_count >= 2:
        score += 0.10
    if subdomain_count >= 2:
        score += 0.08
    if len(url) >= 70:
        score += 0.08

    return {
        "url": url,
        "host": host,
        "tld": tld,
        "entropy_full": h_full,
        "entropy_host": h_host,
        "entropy_path": h_path,
        "digit_ratio": digit_ratio,
        "hyphen_count": hyphen_count,
        "is_punycode": is_punycode,
        "has_non_ascii": has_non_ascii,
        "is_ip": is_ip,
        "is_shortener": is_shortener,
        "is_suspicious_tld": is_suspicious_tld,
        "uses_http": uses_http,
        "brand_flags": brand_flags,
        "risk_score": round(min(score, 1.0), 4),
    }


def analyze_attachments(attachments: list[str] | None) -> dict[str, Any]:
    """Detect dangerous, macro-enabled, double-extension, and archive attachments."""
    items = attachments or []
    flags: list[str] = []
    score = 0.0
    for name in items:
        low = name.lower().strip()
        if re.search(r"\.(pdf|doc|docx|xls|xlsx|jpg|png)\.(exe|scr|bat|js|vbs|cmd)$", low):
            flags.append(f"double_extension:{name}")
            score += 0.85
            continue
        ext = "." + low.rsplit(".", 1)[-1] if "." in low else ""
        if ext in DANGEROUS_EXTENSIONS:
            if ext in {".html", ".htm"}:
                flags.append(f"html_smuggling_risk:{name}")
                score += 0.55
            elif ext in {".xlsm", ".docm", ".pptm"}:
                flags.append(f"macro_enabled:{name}")
                score += 0.65
            else:
                flags.append(f"executable:{name}")
                score += 0.80
        elif ext in ARCHIVE_EXTENSIONS:
            flags.append(f"archive_attachment:{name}")
            score += 0.30
    return {
        "count": len(items),
        "flags": flags,
        "risk_score": round(min(score, 1.0), 4),
    }


def analyze_sender_alignment(
    sender: str,
    reply_to: str,
    spf: str = "unknown",
    dmarc: str = "unknown",
) -> dict[str, Any]:
    """Evaluate sender/reply-to mismatch, spoofed brand sender, and SPF/DMARC."""
    s_dom = extract_domain(sender)
    r_dom = extract_domain(reply_to) if reply_to else s_dom
    s_reg = registered_domain(s_dom) if s_dom else ""
    r_reg = registered_domain(r_dom) if r_dom else ""

    mismatch = bool(s_reg and r_reg and s_reg != r_reg)
    reply_is_free = r_reg in FREE_EMAIL_PROVIDERS
    sender_tld_sus = (s_dom.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS) if "." in s_dom else False
    sender_punycode = "xn--" in s_dom
    sender_brands = _detect_brand_spoof(s_dom) if s_dom else []

    spf_low = (spf or "unknown").lower()
    dmarc_low = (dmarc or "unknown").lower()

    score = 0.0
    flags: list[str] = []
    if mismatch:
        score += 0.38 if reply_is_free else 0.32
        flags.append(f"reply_to_mismatch:{s_reg}->{r_reg}")
    if sender_punycode:
        score += 0.45
        flags.append("sender_punycode_homograph")
    if sender_brands:
        score += 0.35
        flags.extend(f"sender_{b}" for b in sender_brands)
    if sender_tld_sus:
        score += 0.24
        flags.append(f"sender_suspicious_tld:{s_dom.rsplit('.', 1)[-1]}")
    if spf_low == "fail":
        score += 0.28
        flags.append("spf_fail")
    elif spf_low == "softfail":
        score += 0.16
        flags.append("spf_softfail")
    elif spf_low == "none":
        score += 0.10
        flags.append("spf_none")
    if dmarc_low == "fail":
        score += 0.24
        flags.append("dmarc_fail")
    elif dmarc_low == "none":
        score += 0.08
        flags.append("dmarc_none")

    return {
        "sender_domain": s_dom,
        "reply_to_domain": r_dom,
        "mismatch": mismatch,
        "spf": spf_low,
        "dmarc": dmarc_low,
        "flags": flags,
        "risk_score": round(min(score, 1.0), 4),
    }


def extract_email_features(email: dict[str, Any]) -> dict[str, Any]:
    """Extract all structural, URL entropy, sender, and attachment features."""
    subject = email.get("subject", "")
    body = email.get("body", "")
    sender = email.get("sender", "")
    reply_to = email.get("reply_to", sender)
    headers = email.get("headers") or {}
    text = f"{subject}\n{body}"

    urls = extract_urls(text)
    url_analyses = [analyze_url(u) for u in urls]
    max_url_risk = max((u["risk_score"] for u in url_analyses), default=0.0)
    max_entropy_full = max((u["entropy_full"] for u in url_analyses), default=0.0)
    max_entropy_host = max((u["entropy_host"] for u in url_analyses), default=0.0)
    has_punycode = any(u["is_punycode"] or u["has_non_ascii"] for u in url_analyses) or ("xn--" in sender.lower())
    has_ip_url = any(u["is_ip"] for u in url_analyses)
    has_shortener = any(u["is_shortener"] for u in url_analyses)
    has_brand_spoof = any(u["brand_flags"] for u in url_analyses) or any(
        "brand_spoof" in f or "typosquat" in f for f in analyze_sender_alignment(sender, reply_to).get("flags", [])
    )

    sender_info = analyze_sender_alignment(
        sender=sender,
        reply_to=reply_to,
        spf=headers.get("spf", "unknown"),
        dmarc=headers.get("dmarc", "unknown"),
    )
    attachment_info = analyze_attachments(headers.get("attachments", []))

    return {
        "url_count": len(url_analyses),
        "urls": url_analyses,
        "max_url_risk": max_url_risk,
        "max_entropy_full": max_entropy_full,
        "max_entropy_host": max_entropy_host,
        "has_punycode": has_punycode,
        "has_ip_url": has_ip_url,
        "has_shortener": has_shortener,
        "has_brand_spoof": has_brand_spoof,
        "sender": sender_info,
        "attachments": attachment_info,
    }
