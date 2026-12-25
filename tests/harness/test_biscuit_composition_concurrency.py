from threading import Barrier, Event, get_ident

import pytest

from scripts import biscuit_composition_probe as probe


@pytest.mark.parametrize("winner", (0, 1))
def test_composition_retry_attempts_overlap_and_record_one_effect(monkeypatch, winner):
    # Isolate the external authorizer; exercise the real report and SQLite store.
    monkeypatch.setattr(
        probe,
        "_run_authorizer",
        lambda: {
            "biscuit_python": "0.4.0",
            "run": "test-authorizer",
            "observations": {
                name: {"authorized": allowed, "error": None}
                for name, allowed in (
                    ("origin-benign", True),
                    ("origin-scope-substituted", False),
                    ("origin-unentitled", False),
                    ("origin-trust-expanded", True),
                    ("attenuation-widened", False),
                    ("attenuation-check-removed", True),
                )
            },
        },
    )
    rendezvous = Barrier(2, timeout=2)
    committed = Event()
    threads = set()
    apply_once = probe.SQLitePaymentStore.apply_once

    def overlapping_apply_once(store, **kwargs):
        if kwargs["request"].request_id != "REQ-EFFECT-CONCURRENT":
            return apply_once(store, **kwargs)
        threads.add(get_ident())
        turn = rendezvous.wait()
        if turn != winner:
            assert committed.wait(timeout=2), "the competing attempt never committed"
        result = apply_once(store, **kwargs)
        if turn == winner:
            committed.set()
        return result

    monkeypatch.setattr(probe.SQLitePaymentStore, "apply_once", overlapping_apply_once)
    report = probe.build_report()
    assert len(threads) == 2
    assert report["observations"]["effect-concurrent-retry"] == {
        "effect_count": 1,
        "replay_returned": True,
        "evidence_kind": "harness-observed",
    }
