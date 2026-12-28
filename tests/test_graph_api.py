import threading

from web.backend.graph_api import _get_or_create_graph


def test_concurrent_calls_return_same_instance():
    """Concurrent _get_or_create_graph calls must return the same singleton instance.

    get_engine() lazily creates a global AttackGraphEngine singleton (SHAD-G02 fix:
    per-request instances meant graph routes always returned empty data). Without
    a lock around the lazy init, two threads can both see the engine is missing,
    both create one, and one is silently discarded.
    """
    results = []
    errors = []

    def get_instance():
        try:
            g = _get_or_create_graph("any-target.com")
            results.append(id(g) if g is not None else None)
        except Exception as exc:
            errors.append(str(exc))

    threads = [threading.Thread(target=get_instance) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors, f"Concurrent access raised errors: {errors}"

    non_none = [r for r in results if r is not None]
    if non_none:
        unique_ids = set(non_none)
        assert len(unique_ids) == 1, (
            f"Race condition: {len(unique_ids)} different graph engine instances "
            f"created by concurrent threads. Expected 1 (global singleton)."
        )


def test_different_targets_share_the_same_global_singleton():
    """_get_or_create_graph ignores `target` by design: it always returns the
    global scan-populated AttackGraphEngine singleton (SHAD-G02 fix), not a
    per-target instance.
    """
    g1 = _get_or_create_graph("target-a.com")
    g2 = _get_or_create_graph("target-b.com")

    if g1 is not None and g2 is not None:
        assert id(g1) == id(g2), (
            "_get_or_create_graph must return the same global singleton "
            "regardless of target (per the SHAD-G02 fix)"
        )
