# Dependency / Tool / Database Upgrade Plan + SBOM

Status tracker for the full-stack upgrade effort (Tier 1 patch/minor + Tier 2 major
version bumps across Python, npm, Go-based recon tools, and the three stateful
databases), plus the standing SBOM.

**Working rules for every item below (no exceptions):**
1. One item at a time. Never start item N+1 until item N is committed.
2. Identify every call-site in this codebase that touches the thing being upgraded
   (`grep`/`lsp references`) before touching it — this defines "proper wiring" and
   the blast radius.
3. Write (or identify an existing) test that exercises that integration point for
   real behavior — not a tautology, not a "does it import" stub. Run it on the
   *current* version first and confirm it passes — that's the baseline, proof the
   test is real.
4. Apply the upgrade.
5. Run the same test again. If it fails, migrate the calling code to the new API
   (root cause — not a version pin, not a try/except workaround) until it passes.
   If the migration is large enough to need its own sub-plan, stop and say so
   before proceeding.
6. Run the 4 standing quality gates (compile, imports, health, hygiene).
7. Check the new version's changelog for features directly or indirectly usable by
   existing code at that call site; wire in anything that's a genuine fit (not
   speculative — only what the current code's call sites can actually use).
8. Commit with a message stating exactly what changed and why. Update this file's
   status table in the same commit.
9. Pause and ask before anything irreversible or ambiguous (schema-breaking DB
   migration, an API with no compatible migration path, anything where "latest"
   in this environment's index doesn't match real-world expectations).

**Bias audit** (tied to the agents/strategies/features in play): any item that
touches `offensive_router.py`, `finding_judge.py`, `model_orchestrator.py`, or
severity/confidence scoring gets an explicit check for hardcoded model/vendor
preference or systematic severity skew as part of its own step 7 — logged in the
status table, not skipped silently.

## Status legend
`TODO` not started · `TESTING` test written, baseline run · `IN PROGRESS` upgrading/migrating · `DONE` committed · `BLOCKED` needs a decision · `DEFERRED` explicit reason given

## Phase 0 — Tier 1 (patch/minor, same major version — low risk, finish first)

| # | Item | Status | Notes |
|---|---|---|---|
| 0.1 | OS packages (apt) | DONE | 19 patch packages applied; docker-ce bump restarted all containers cleanly (volumes intact), confirmed healthy |
| 0.2 | Go-based recon tools (39 binaries) | IN PROGRESS | Exact module paths extracted via `go version -m`; backup taken at `~/go/bin.bak-20261228`; updates paused mid-run for this plan |
| 0.3 | nuclei-templates | TODO | `nuclei -update-templates` |
| 0.4 | DB images, same major tag (`postgres:16`, `neo4j:5`, `redis:7-alpine`) | TODO | `docker compose pull` within pinned major — gets newest patch only |
| 0.5 | Python packages, latest stays within current major | TODO | Filter `pip list --outdated` by major-version match before bumping |
| 0.6 | npm packages, `npm update` (respects package.json semver range) | TODO | |

## Phase 1 — Tier 2 Python, narrow blast radius first

| # | Item | Current → Latest | Status | Call sites (to fill in before touching) |
|---|---|---|---|---|
| 1.1 | bcrypt | 4.0.1 → 5.1.0 | DONE | Zero direct call sites in our own code (verified: whole-repo grep for `bcrypt` import/call — only hash-format regex patterns in secret-detection tooling, and doc/test string literals). Transitive via `paramiko` (unused directly) and `mobsf` (REST-API wrapper only, never `import mobsf`). pip flagged `mobsf==4.4.5 requires bcrypt==4.0.1` as an exact-pin conflict; verified empirically with `import mobsf` and `mobsf_wrapper` both importing cleanly on 5.1.0 — stale overcautious pin, not a real break. Verified via the 4 standing gates (no bespoke test — none would exercise real behavior, would be fake). |
| 1.2 | cryptography | 44.0.3 → 51.0.1 | TODO | |
| 1.3 | Other narrow single-purpose major bumps (semver, sqlparse, service-identity, etc.) | varies | TODO | one sub-item each, same discipline |
| 1.4 | anthropic SDK | 0.112.0 → 2.25.0 | TODO | wide blast radius — every LLM call in `infra/llm_provider.py` and callers |
| 1.5 | fastapi / starlette | current → latest | TODO | widest blast radius — all of `web/backend/main.py` (11k+ lines) |
| 1.6 | torch / transformers / tokenizers / huggingface_hub | varies | TODO | ML stack; check spacy/sentence-transformer compatibility pins |

## Phase 2 — Tier 2 Frontend, narrow to wide

| # | Item | Current → Latest | Status |
|---|---|---|---|
| 2.1 | react-router-dom | 6.30.6 → 7.18.8 | TODO |
| 2.2 | zustand | 4.5.7 → 5.1.1 | TODO |
| 2.3 | lucide-react | 0.441.0 → 1.96.0 | TODO |
| 2.4 | recharts | 2.15.4 → 3.11.3 | TODO |
| 2.5 | tailwindcss | 3.4.19 → 4.3.5 | TODO |
| 2.6 | vite / @vitejs/plugin-react | 5.4.21 → 8.4.6 | TODO |
| 2.7 | react / react-dom | 18.3.1 → 19.3.1 | TODO — last, once everything above is stable |

## Phase 3 — Tier 2 Databases (backup-first, highest risk)

| # | Item | Current → Latest major | Status |
|---|---|---|---|
| 3.1 | Redis | 7 → 8 | TODO — narrowest data model, do first |
| 3.2 | Neo4j | 5 → 6 | TODO — Cypher compatibility check required |
| 3.3 | Postgres | 16 → latest major | TODO — holds all findings/scan data; `pg_upgrade` or dump/restore, full backup mandatory before touching |

## SBOM

Maintained at `SBOM.md` (generated from `pip list`, `npm list`, `go version -m`,
`docker images`, `apt list --installed`), regenerated after every completed item
above in the same commit as that item.
