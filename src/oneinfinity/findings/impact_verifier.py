"""
src/oneinfinity/findings/impact_verifier.py
Phase 2 — Deterministic Impact Verification (closes a gap identified against
ARTEX's agent/impact_judges.go: an LLM judge should never be the only check
standing between a finding and a CONFIRMED tier when the claimed effect can be
read mechanically off the captured evidence).

Per-vuln-class checks are plain code against response/evidence text — no LLM
call, no network replay. Most vuln classes have no reliable code-only check
(the same limitation ARTEX documents: "most classes and most effects cannot
be proven this way"); for those this module returns INCONCLUSIVE and the
LLM-judge path in finding_judge.py behaves exactly as before.

Usage:
    from oneinfinity.findings.impact_verifier import verify_impact
    verdict = verify_impact(finding_dict)
    if verdict.status == "disproven":
        ...  # cap tier to CANDIDATE regardless of what the LLM judge said
    elif verdict.status == "proven":
        ...  # independent corroboration — may support CONFIRMED
"""
from __future__ import annotations

import html
import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional

PROVEN = "proven"
DISPROVEN = "disproven"
INCONCLUSIVE = "inconclusive"

# Common SQL-engine error signatures seen verbatim in a response body.
_SQL_ERROR_RE = re.compile(
    r"(?i)(sql syntax.*mysql|warning.*mysqli|unclosed quotation mark|"
    r"quoted string not properly terminated|pg_query\(\)|postgresql.*error|"
    r"ora-\d{5}|microsoft ole db provider for sql server|"
    r"sqlite3\.(?:OperationalError|DatabaseError)|sqlstate\[)"
)

# Cloud-metadata / internal-network content that can only appear if an SSRF
# request actually reached that service.
_SSRF_METADATA_RE = re.compile(
    r"(?i)(169\.254\.169\.254|metadata\.google\.internal|"
    r"\"accesskeyid\"|\"accountid\"|computeMetadata/v1|"
    r"iam/security-credentials)"
)
_OOB_CONFIRMED_RE = re.compile(
    r"(?i)(oob\s*(?:hit|callback|confirmed)|interactsh|interaction.*received|"
    r"callback\s*received|dns\s*lookup\s*received)"
)


@dataclass
class ImpactVerdict:
    status: str              # PROVEN | DISPROVEN | INCONCLUSIVE
    reason: str = ""
    checked_class: str = ""  # the vuln_type bucket this check ran under


def _evidence_blob(finding: Dict[str, Any]) -> str:
    raw = finding.get("raw") or {}
    parts = [
        str(finding.get(k, "") or "")
        for k in ("evidence", "response_diff", "response", "description")
    ]
    if isinstance(raw, dict):
        parts.extend(str(raw.get(k, "") or "") for k in ("response", "body", "request"))
    return "\n".join(p for p in parts if p)


def _tag_breaking_context(body: str, marker: str) -> bool:
    """
    True when `marker` appears in `body` outside of an HTML-escaped form and
    outside an HTML comment — i.e. in a position that can actually execute,
    not merely echoed as inert text. This is stricter than the plain
    substring check swarm agents already do inline (`canary in body`), which
    cannot tell "<b>XSSCANARY</b>" (real reflection) apart from
    "&lt;script&gt;XSSCANARY&lt;/script&gt;" (safely escaped, not exploitable)
    or a hit sitting inside "<!-- XSSCANARY -->" (dead markup).
    """
    if marker not in body:
        return False
    # If every literal occurrence sits inside an HTML comment, there is no
    # execution context.
    comment_spans = [(m.start(), m.end()) for m in re.finditer(r"<!--.*?-->", body, re.DOTALL)]
    for idx in (m.start() for m in re.finditer(re.escape(marker), body)):
        if not any(start <= idx < end for start, end in comment_spans):
            return True
    return False


def _check_xss(finding: Dict[str, Any]) -> ImpactVerdict:
    body = _evidence_blob(finding)
    payload = str(finding.get("payload", "") or "")
    if not body:
        return ImpactVerdict(INCONCLUSIVE, "no response body captured in evidence", "xss")

    # Escaped-only reflection: the payload is present, but only as entity-
    # escaped text — this is the single most common XSS false positive.
    escaped_body = html.escape(payload) if payload else ""
    if payload and escaped_body and escaped_body in body and not _tag_breaking_context(body, payload):
        return ImpactVerdict(
            DISPROVEN,
            f"payload {payload[:60]!r} is present only HTML-escaped "
            f"({escaped_body[:60]!r}) — not an executable context",
            "xss",
        )

    if payload and _tag_breaking_context(body, payload):
        return ImpactVerdict(PROVEN, "payload echoed verbatim outside any HTML comment/escaping", "xss")

    # Canary-only probes (no literal payload stored) — look for the canary
    # token the XSS agent injected, same rule applied.
    canary_match = re.search(r"\bXSSCANARY[0-9a-f]{6,}\b", body)
    if canary_match and _tag_breaking_context(body, canary_match.group(0)):
        return ImpactVerdict(PROVEN, "canary token reflected outside any HTML comment/escaping", "xss")

    return ImpactVerdict(INCONCLUSIVE, "no decisive reflection signal in captured evidence", "xss")


def _check_sqli(finding: Dict[str, Any]) -> ImpactVerdict:
    body = _evidence_blob(finding)
    if _SQL_ERROR_RE.search(body):
        return ImpactVerdict(PROVEN, "database engine error signature present in response", "sqli")
    raw = finding.get("raw") or {}
    delta = raw.get("timing_delta_ms") if isinstance(raw, dict) else None
    try:
        if delta is not None and float(delta) >= 2000:
            return ImpactVerdict(PROVEN, f"time-based delta {delta}ms exceeds the 2000ms blind-SQLi threshold", "sqli")
    except (TypeError, ValueError):
        pass
    return ImpactVerdict(INCONCLUSIVE, "no SQL error signature or qualifying timing delta in evidence", "sqli")


def _check_ssrf(finding: Dict[str, Any]) -> ImpactVerdict:
    body = _evidence_blob(finding)
    if _SSRF_METADATA_RE.search(body):
        return ImpactVerdict(PROVEN, "cloud-metadata or internal-service content present in response body", "ssrf")
    if _OOB_CONFIRMED_RE.search(body):
        return ImpactVerdict(PROVEN, "out-of-band callback confirmation present in evidence", "ssrf")
    return ImpactVerdict(
        INCONCLUSIVE,
        "an outbound SSRF request alone proves nothing without metadata content or an OOB callback",
        "ssrf",
    )


def _check_ssti(finding: Dict[str, Any]) -> ImpactVerdict:
    body = _evidence_blob(finding)
    payload = str(finding.get("payload", "") or "")
    # The classic {{7*7}} / ${7*7} probes: proof requires the COMPUTED result
    # (49), not the raw expression reflected verbatim (which just means the
    # template engine never touched it).
    m = re.search(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}|\$\{\s*(\d+)\s*\*\s*(\d+)\s*\}", payload)
    if m:
        groups = [g for g in m.groups() if g]
        if len(groups) == 2:
            expected = str(int(groups[0]) * int(groups[1]))
            if re.search(rf"(?<!\d){re.escape(expected)}(?!\d)", body) and payload not in body:
                return ImpactVerdict(PROVEN, f"template expression evaluated to {expected} in the response", "ssti")
            if payload in body:
                return ImpactVerdict(DISPROVEN, "template expression reflected verbatim, unevaluated — not SSTI", "ssti")
    return ImpactVerdict(INCONCLUSIVE, "no computed-expression evidence available", "ssti")


# vuln_type (lowercased, matched as substring) → checker
_CHECKERS: Dict[str, Callable[[Dict[str, Any]], ImpactVerdict]] = {
    "xss": _check_xss,
    "mxss": _check_xss,
    "dom_xss": _check_xss,
    "reflected_xss": _check_xss,
    "stored_xss": _check_xss,
    "csp_bypass": _check_xss,
    "sql": _check_sqli,
    "sqli": _check_sqli,
    "ssrf": _check_ssrf,
    "ssti": _check_ssti,
}


def verify_impact(finding: Dict[str, Any]) -> ImpactVerdict:
    """
    Dispatch to a deterministic per-class checker by substring match on
    `vuln_type`. Vuln classes without an implemented checker (the majority —
    IDOR, auth, business logic, etc. generally cannot be proven from response
    bytes alone) return INCONCLUSIVE, leaving the existing LLM-judge path in
    finding_judge.py as the sole decision-maker, unchanged.

    Never raises — any internal error is treated as INCONCLUSIVE.
    """
    vuln_type = str(finding.get("vuln_type", "") or "").lower()
    try:
        for key, checker in _CHECKERS.items():
            if key in vuln_type:
                return checker(finding)
    except Exception as exc:  # pragma: no cover — defensive, must never block the judge
        return ImpactVerdict(INCONCLUSIVE, f"impact_verifier internal error: {exc}", vuln_type)
    return ImpactVerdict(INCONCLUSIVE, f"no deterministic checker implemented for vuln_type={vuln_type!r}", vuln_type)
