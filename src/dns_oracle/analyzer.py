"""Explainable DNS domain scoring: DGA entropy, homographs, tunneling, and typosquats."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import asdict, dataclass
from typing import Iterable, Sequence

_TOP_BRANDS = (
    "google.com",
    "github.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "paypal.com",
    "cloudflare.com",
    "openai.com",
)
_TRACKER_HINTS = ("telemetry", "metrics", "pixel", "beacon", "adservice", "doubleclick", "omtrdc", "criteo")
_SUSPICIOUS_TLDS = {"tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "zip", "mov"}
_HEX_OR_B64_RE = re.compile(r"^[a-f0-9]{16,}$|^[A-Za-z0-9+/=_-]{24,}$")


@dataclass(frozen=True)
class DomainVerdict:
    domain: str
    risk_score: float
    verdict: str
    entropy: float
    digit_ratio: float
    homograph_risk: bool
    tunneling_risk: bool
    tracker_risk: bool
    reasons: list[str]

    def to_dict(self) -> dict:
        return asdict(self)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _has_non_ascii(s: str) -> bool:
    return any(ord(ch) > 127 for ch in s)


def analyze_domain(raw_domain: str, *, cname_chain: Sequence[str] = ()) -> DomainVerdict:
    """Compute an explainable 0-100 threat score for a domain and optional CNAME chain."""
    domain = raw_domain.strip().rstrip(".").lower()
    if not domain:
        raise ValueError("Domain must not be empty")

    labels = [lbl for lbl in domain.split(".") if lbl]
    tld = labels[-1] if labels else ""
    reg_domain = ".".join(labels[-2:]) if len(labels) >= 2 else domain
    sld = labels[-2] if len(labels) >= 2 else labels[0]
    subdomain = ".".join(labels[:-2]) if len(labels) > 2 else ""

    ent = shannon_entropy(sld)
    alnum = [c for c in sld if c.isalnum()]
    digits = sum(1 for c in alnum if c.isdigit())
    digit_ratio = (digits / len(alnum)) if alnum else 0.0

    score = 0.0
    reasons: list[str] = []

    # 1. DGA entropy, digit density & vowel-starved consonant mash on second-level label
    if len(sld) >= 10 and ent >= 3.6:
        pts = min(35.0, (ent - 3.2) * 32.0)
        score += pts
        reasons.append(f"High second-level entropy ({ent:.2f} bits/char on '{sld}') — DGA-like")
    if digit_ratio >= 0.35 and len(sld) >= 6:
        score += 20.0
        reasons.append(f"High digit density ({digit_ratio * 100:.0f}%) inside domain label")
    letters = [c for c in sld if c.isalpha()]
    if len(letters) >= 8:
        vowel_ratio = sum(1 for c in letters if c in "aeiou") / len(letters)
        if vowel_ratio < 0.15:
            score += 22.0
            reasons.append(f"Abnormal vowel scarcity ({vowel_ratio * 100:.0f}% vowels) in '{sld}' — algorithmic DGA signal")

    # 2. Homograph / Punycode spoofing
    homograph_risk = False
    if "xn--" in domain or _has_non_ascii(domain):
        homograph_risk = True
        score += 32.0
        reasons.append("Internationalized/Punycode label ('xn--' or non-ASCII) — homograph spoof check")

    # 3. Brand typosquatting
    if reg_domain not in _TOP_BRANDS:
        for brand in _TOP_BRANDS:
            dist = _levenshtein(reg_domain, brand)
            if 1 <= dist <= 2:
                score += 38.0
                reasons.append(f"Possible typosquatting of '{brand}' (edit distance = {dist})")
                break

    # 4. DNS tunneling / exfiltration payload in subdomains
    tunneling_risk = False
    if subdomain and (len(subdomain) >= 28 or any(_HEX_OR_B64_RE.match(lbl) for lbl in labels[:-2])):
        tunneling_risk = True
        score += 34.0
        reasons.append(f"Encoded/high-length subdomain payload ('{subdomain[:28]}...') — possible DNS tunneling")

    # 5. Tracker / CNAME cloaking hints
    tracker_risk = False
    joined_chain = " ".join([domain, *(c.lower() for c in cname_chain)])
    hit_hints = [h for h in _TRACKER_HINTS if h in joined_chain]
    if hit_hints:
        tracker_risk = True
        score += 22.0
        reasons.append(f"Tracker / telemetry pattern matched ({', '.join(hit_hints[:3])})")
    if cname_chain:
        last_cname = cname_chain[-1].lower().rstrip(".")
        if reg_domain != ".".join(last_cname.split(".")[-2:]):
            score += 15.0
            reasons.append(f"Cross-domain CNAME cloaking chain -> {last_cname}")

    # 6. Suspicious TLD risk modifier
    if tld in _SUSPICIOUS_TLDS and score > 0:
        score += 10.0
        reasons.append(f"Elevated-abuse TLD '.{tld}' combined with other signals")

    final_score = round(min(100.0, score), 1)
    if final_score >= 60.0:
        verdict = "BLOCK"
    elif final_score >= 28.0:
        verdict = "WARN"
    else:
        verdict = "ALLOW"
        if not reasons:
            reasons.append("Low entropy, clean ASCII labels, no tunneling or lookalike signals")

    return DomainVerdict(
        domain=domain,
        risk_score=final_score,
        verdict=verdict,
        entropy=round(ent, 3),
        digit_ratio=round(digit_ratio, 3),
        homograph_risk=homograph_risk,
        tunneling_risk=tunneling_risk,
        tracker_risk=tracker_risk,
        reasons=reasons,
    )


def analyze_batch(domains: Iterable[str]) -> list[DomainVerdict]:
    """Score a batch of domains and return them sorted highest-risk first."""
    results = [analyze_domain(d) for d in domains if d.strip()]
    results.sort(key=lambda v: v.risk_score, reverse=True)
    return results
