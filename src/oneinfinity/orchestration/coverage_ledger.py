"""
src/oneinfinity/orchestration/coverage_ledger.py
Phase 3 — Coverage Ledger (closes a gap identified against ARTEX's
coverage_proof.go / puct.go: a scan should know formally which declared
surface has not yet been tested, rather than declaring convergence purely on
"no new findings for N iterations" — which can under-cover a target that
just responds slowly).

Design constraints (deliberately conservative — see AGENTS.md stability
contract, god_mode_engine.py is the most fragile file in the codebase):
  - Additive only. Disabled, or data-starved (no declared surface recorded
    yet), it changes nothing: ConvergenceChecker.is_converged() falls back
    to its original behavior exactly.
  - Never raises the stopping bar past the existing hard caps. The
    convergence LOOP in GodModeConductor still enforces max_time /
    max_findings / stop-sentinel completely independently of this ledger —
    a scan can never run longer than those already allow. This ledger can
    only make a *heuristic* "converged, nothing new" declaration wait, never
    override a hard cap.
  - Fed by exactly two real choke points instead of retrofitting every one
    of the ~50 external tool wrappers:
      1. ScanAgent.run_tool() in agents/scan_agent.py — one hook covers
         nuclei/dalfox/sqlmap/... as a single integration point.
      2. SwarmAgent.report_findings() in swarm/swarm_intelligence_engine.py —
         one hook covers all 16 swarm agent types as a single integration.
  - Per-scan, not global: keyed by scan_id, cleared when a scan finalizes
    (see clear_ledger()) so a long-running process does not leak memory
    across many scans.

Usage:
    from oneinfinity.orchestration.coverage_ledger import get_ledger
    ledger = get_ledger(scan_id)
    ledger.record_declared(url)                       # from NEW_ENDPOINT
    ledger.record_tested(url, vuln_class="xss", source="nuclei")
    ledger.coverage_ratio()      # 0.0 - 1.0
    ledger.summary()             # dict for the honest residual-gap report
"""
from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field
from typing import Dict, List, Set
from urllib.parse import urlparse

# Trailing numeric path segments collapse to a template so /user/1, /user/2,
# ... count as the same declared surface instead of growing forever.
_NUMERIC_SEGMENT_RE = re.compile(r"/\d+(?=/|$)")


def _normalize_surface(url: str) -> str:
    """host+templated-path, no query string, no scheme — the ledger's unit of coverage."""
    if not url:
        return ""
    try:
        p = urlparse(url if "://" in url else f"//{url}")
        host = (p.netloc or p.path.split("/")[0]).lower()
        path = p.path if p.netloc else "/" + "/".join(p.path.split("/")[1:])
        path = _NUMERIC_SEGMENT_RE.sub("/{id}", path) or "/"
        return f"{host}{path}"
    except Exception:
        return url.lower().split("?")[0]


@dataclass
class CoverageLedger:
    """Per-scan declared-vs-tested surface tracker."""
    scan_id: str
    _declared: Set[str] = field(default_factory=set)
    _tested: Dict[str, Set[str]] = field(default_factory=dict)  # surface -> {vuln_classes tested}
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def record_declared(self, url: str) -> None:
        surface = _normalize_surface(url)
        if surface:
            with self._lock:
                self._declared.add(surface)

    def record_tested(self, url: str, vuln_class: str = "generic", source: str = "") -> None:
        surface = _normalize_surface(url)
        if not surface:
            return
        with self._lock:
            self._declared.add(surface)  # a tested surface is, by definition, declared
            self._tested.setdefault(surface, set()).add(vuln_class or "generic")

    def coverage_ratio(self) -> float:
        """Fraction of declared surfaces with at least one recorded test. 1.0 when nothing declared yet."""
        with self._lock:
            if not self._declared:
                return 1.0  # no data -> never block convergence on this alone
            tested_count = sum(1 for s in self._declared if s in self._tested)
            return tested_count / len(self._declared)

    def declared_count(self) -> int:
        with self._lock:
            return len(self._declared)

    def gaps(self, limit: int = 20) -> List[str]:
        """Declared surfaces with zero recorded tests — the honest residual list."""
        with self._lock:
            untested = sorted(s for s in self._declared if s not in self._tested)
        return untested[:limit]

    def summary(self) -> dict:
        with self._lock:
            declared = len(self._declared)
            tested = sum(1 for s in self._declared if s in self._tested)
        return {
            "declared_surfaces": declared,
            "tested_surfaces": tested,
            "coverage_ratio": (tested / declared) if declared else 1.0,
            "untested_sample": self.gaps(limit=20),
        }


# ── Per-scan registry ──────────────────────────────────────────────────────────

_ledgers: Dict[str, CoverageLedger] = {}
_registry_lock = threading.Lock()


def get_ledger(scan_id: str) -> CoverageLedger:
    """Return (or lazily create) the CoverageLedger for `scan_id`."""
    with _registry_lock:
        ledger = _ledgers.get(scan_id)
        if ledger is None:
            ledger = CoverageLedger(scan_id=scan_id)
            _ledgers[scan_id] = ledger
        return ledger


def clear_ledger(scan_id: str) -> None:
    """Drop the ledger for a finalized scan — call from ReportMission / scan teardown."""
    with _registry_lock:
        _ledgers.pop(scan_id, None)
