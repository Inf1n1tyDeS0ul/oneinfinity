"""
src/oneinfinity/swarm/hypothesis_tournament.py
Phase 4 -- Multi-angle Hypothesis Tournament (closes a gap identified against
ARTEX's agent/tournament.go + agent/puct.go: distinct attack angles against
the same target should be explored CONCURRENTLY, with an explicit winner,
rather than a single EMA-ranked priority queue probed strictly sequentially).

Design constraints:
  - Generic over any SwarmAgent subclass: takes a caller-supplied async probe
    function and duck-typed hypothesis/finding objects (attribute access via
    getattr only) -- this module does not import or know about Hypothesis,
    AgentFinding, XSS, SQLi, or any other vuln-specific type.
  - Additive: a caller that never invokes run_tournament() is completely
    unaffected. The tournament does not replace an agent's existing
    execute_tests() loop -- it is meant to run BEFORE it as a front-loaded
    concurrency pass over one representative hypothesis per angle; the
    dedup keys it returns let the existing sequential loop skip re-probing
    the same hypothesis, so total probe volume does not increase.
  - Bounded concurrency: exactly one asyncio task per branch, never more
    than len(branches) concurrent probes.
  - Never raises: a branch whose probe errors contributes no findings for
    that branch but does not prevent other branches from reporting, and does
    not fail the tournament as a whole. Callers should still wrap the whole
    call in try/except as defense-in-depth (see swarm_intelligence_engine.py
    XSSAgent.execute_tests for the reference integration).

Usage:
    from oneinfinity.swarm.hypothesis_tournament import run_tournament, group_by_vector

    branches = group_by_vector(hypotheses, {
        "reflection": {"reflected_xss", "dom_xss"},
        "storage":    {"stored_xss", "blind_xss"},
        "bypass":     {"csp_bypass", "postmessage_xss"},
    })
    result = await run_tournament(branches, probe_fn=self._probe_reflection_fn)
    findings.extend(result.findings)
    seen.update(result.tested_dedup_keys)
"""
from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional, Set

logger = logging.getLogger(__name__)

# Hypothesis -> Optional[AgentFinding] (both duck-typed; see module docstring)
ProbeFn = Callable[[Any], Awaitable[Optional[Any]]]


@dataclass
class BranchResult:
    branch: str
    findings: List[Any] = field(default_factory=list)
    tested_dedup_keys: Set[str] = field(default_factory=set)
    error: Optional[str] = None


@dataclass
class TournamentResult:
    branch_results: Dict[str, "BranchResult"] = field(default_factory=dict)
    winner: Optional[Any] = None          # highest-confidence finding across all branches
    winning_branch: str = ""

    @property
    def findings(self) -> List[Any]:
        out: List[Any] = []
        for br in self.branch_results.values():
            out.extend(br.findings)
        return out

    @property
    def tested_dedup_keys(self) -> Set[str]:
        out: Set[str] = set()
        for br in self.branch_results.values():
            out |= br.tested_dedup_keys
        return out


def group_by_vector(
    hypotheses: List[Any],
    branches: Dict[str, Set[str]],
    max_per_branch: int = 1,
) -> Dict[str, List[Any]]:
    """
    Partition `hypotheses` (duck-typed objects exposing `.attack_vector` and
    `.priority`) into named branches by attack_vector membership. Within each
    branch, keeps only the top `max_per_branch` hypotheses by priority -- the
    tournament probes ONE representative per angle by default, not every
    hypothesis in that angle; the caller's existing sequential loop still
    covers the rest (this is a front-loaded concurrency pass, not a
    replacement for full coverage).

    Hypotheses whose attack_vector matches no branch, or a branch with no
    matching hypotheses, are simply absent from the result -- callers should
    treat an empty dict as "nothing to run" and fall through unchanged.
    """
    out: Dict[str, List[Any]] = {}
    for name, vectors in branches.items():
        matching = [h for h in hypotheses if getattr(h, "attack_vector", "") in vectors]
        matching.sort(key=lambda h: getattr(h, "priority", 0.0), reverse=True)
        top = matching[:max_per_branch]
        if top:
            out[name] = top
    return out


def _dedup_key(h: Any) -> str:
    """Matches the `target_node:param:attack_vector` dedup-key convention
    swarm agents already use in their sequential execute_tests loops."""
    ctx = getattr(h, "context", {}) or {}
    return f"{getattr(h, 'target_node', '')}:{ctx.get('param', '')}:{getattr(h, 'attack_vector', '')}"


async def _run_branch(name: str, hypotheses: List[Any], probe_fn: ProbeFn) -> BranchResult:
    result = BranchResult(branch=name)
    for h in hypotheses:
        try:
            finding = await probe_fn(h)
        except Exception as exc:  # a branch's own probe failure must never sink the tournament
            logger.debug("[tournament] branch %s probe error: %s", name, exc)
            result.error = str(exc)
            continue
        result.tested_dedup_keys.add(_dedup_key(h))
        if finding is not None:
            result.findings.append(finding)
    return result


async def run_tournament(
    branches: Dict[str, List[Any]],
    probe_fn: ProbeFn,
    *,
    confidence_key: str = "confidence",
) -> TournamentResult:
    """
    Run every branch concurrently (exactly one asyncio task per branch, so
    concurrency never exceeds len(branches)). Returns a TournamentResult with
    every branch's findings/tested keys and a single declared winner -- the
    finding with the highest `confidence_key` attribute across all branches
    (None if no branch produced a finding).

    Never raises: an empty `branches` dict returns an empty TournamentResult
    immediately; an individual branch task failure degrades that branch to
    an empty, error-tagged result without affecting the others.
    """
    if not branches:
        return TournamentResult()

    tasks = {name: asyncio.create_task(_run_branch(name, hs, probe_fn))
             for name, hs in branches.items()}
    branch_results: Dict[str, BranchResult] = {}
    for name, task in tasks.items():
        try:
            branch_results[name] = await task
        except Exception as exc:  # pragma: no cover -- _run_branch already isolates probe errors
            logger.warning("[tournament] branch %s task failed: %s", name, exc)
            branch_results[name] = BranchResult(branch=name, error=str(exc))

    result = TournamentResult(branch_results=branch_results)
    best_finding, best_branch, best_conf = None, "", -1.0
    for name, br in branch_results.items():
        for f in br.findings:
            conf = float(getattr(f, confidence_key, 0.0) or 0.0)
            if conf > best_conf:
                best_finding, best_branch, best_conf = f, name, conf
    result.winner = best_finding
    result.winning_branch = best_branch
    return result
