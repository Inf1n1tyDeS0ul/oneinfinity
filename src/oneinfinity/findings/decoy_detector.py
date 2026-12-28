"""
src/oneinfinity/findings/decoy_detector.py
Phase 1 — Decoy / Honeypot Detection (closes a gap identified against ARTEX's
agent/decoy_evidence.go: a finding whose only proof sits on a deliberately
planted trap must not be allowed to read as CONFIRMED).

Pure heuristic, evidence-only, no LLM call — this must never block a real
finding, so every check is deliberately conservative: absence of a known
signal means "not suspected", never "suspected".

Usage:
    from oneinfinity.findings.decoy_detector import assess_decoy
    signal = assess_decoy(finding_dict)
    if signal.is_suspected:
        ...  # cap tier, attach signal.reason to the verdict
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List

# ── Signal patterns ────────────────────────────────────────────────────────────

# Path/host keywords that explicitly advertise a trap. A real target rarely
# names an endpoint this way; a deliberately planted canary almost always does.
_BAIT_KEYWORDS_RE = re.compile(
    r"(?i)\b(honeypot|honey-pot|canarytoken|canary-token|deceptiontoken|"
    r"tripwire|decoy|trapdoor|bait-?endpoint|thinkst)\b"
)

# Known deception-platform fingerprints that may leak into response headers,
# bodies, or server banners captured as evidence text.
_VENDOR_FINGERPRINT_RE = re.compile(
    r"(?i)\b(canarytokens\.(?:org|com)|thinkst|trapx|illusive\s*networks|"
    r"attivo\s*networks|cymmetria|cyberseal\s*deception)\b"
)

# Advice text appended to a downgraded verdict, mirroring ARTEX's decoyAdvice —
# tells the operator exactly how to independently corroborate the finding.
_DECOY_ADVICE = (
    " Confirm the effect outside of this suspected trap: on a route the "
    "application itself links to, on another host, or through an "
    "independent out-of-band callback."
)


@dataclass
class DecoySignal:
    """Result of a decoy/honeypot heuristic check on one finding."""
    is_suspected: bool
    reason: str = ""
    confidence: float = 0.0          # 0.0 = no signal, 1.0 = certain bait
    matched_signals: List[str] = field(default_factory=list)

    @property
    def advice(self) -> str:
        return _DECOY_ADVICE if self.is_suspected else ""


def _promiscuous_acceptance_signal(finding: Dict[str, Any]) -> str:
    """
    A single endpoint/param that "succeeds" against every distinct payload a
    scanner threw at it (tracked by some tool wrappers as `raw.variants_tried`
    / `raw.alt_payloads_tried`) cannot distinguish real injection from a sink
    that echoes anything — the classic honeypot tell. Only fires when the
    wrapper actually recorded >= 3 independent attempts, so absence of this
    field is never treated as a signal.
    """
    raw = finding.get("raw") or {}
    if not isinstance(raw, dict):
        return ""
    variants = raw.get("variants_tried") or raw.get("alt_payloads_tried") or []
    if isinstance(variants, list) and len(variants) >= 3:
        successes = sum(1 for v in variants if isinstance(v, dict) and v.get("success"))
        if successes == len(variants):
            return f"all {len(variants)} distinct payload variants against this sink 'succeeded' identically"
    return ""


def assess_decoy(finding: Dict[str, Any]) -> DecoySignal:
    """
    Evidence-only assessment of whether `finding` is likely sourced from a
    planted trap rather than a real vulnerability.

    Never raises. Returns is_suspected=False whenever no concrete signal is
    present — this function only ever adds skepticism, never removes it.
    """
    matched: List[str] = []

    url = str(finding.get("url", "") or finding.get("target", "") or "")
    if _BAIT_KEYWORDS_RE.search(url):
        matched.append(f"URL contains a bait/trap keyword: {url!r}")

    evidence_text = " ".join(
        str(finding.get(k, "") or "")
        for k in ("evidence", "response_diff", "payload", "description")
    )
    raw = finding.get("raw") or {}
    if isinstance(raw, dict):
        evidence_text += " " + " ".join(
            str(raw.get(k, "") or "") for k in ("response", "request", "headers")
        )

    vendor_hit = _VENDOR_FINGERPRINT_RE.search(evidence_text)
    if vendor_hit:
        matched.append(f"response evidence matches known deception-platform fingerprint: {vendor_hit.group(0)!r}")

    promiscuous = _promiscuous_acceptance_signal(finding)
    if promiscuous:
        matched.append(promiscuous)

    if not matched:
        return DecoySignal(is_suspected=False)

    # Confidence scales with number of independent signals, capped at 0.95 —
    # this is a suspicion for the operator to judge, never a hard refusal.
    confidence = min(0.95, 0.45 + 0.25 * len(matched))
    reason = "Decoy check: " + "; ".join(matched) + "."
    return DecoySignal(is_suspected=True, reason=reason, confidence=confidence, matched_signals=matched)
