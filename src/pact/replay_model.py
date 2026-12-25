"""Executable state models for the PACT-MA consume boundary.

The original two-worker model isolates the concurrency race.  The crash model
also explores retry points before the transaction, after a committed effect but
before the caller receives the result, and (for the broken protocol) between an
effect and its completion record.  ``models/ReplayEffect.tla`` independently
checks the same safety boundary with TLC.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass


@dataclass(frozen=True)
class ReplayState:
    stages: tuple[int, int] = (0, 0)
    nullifier_owner: int | None = None
    effects: int = 0


@dataclass(frozen=True)
class ReplayModelResult:
    atomic: bool
    states_explored: int
    max_effects: int
    counterexample: tuple[str, ...] | None


@dataclass(frozen=True)
class CrashReplayState:
    stages: tuple[int, int] = (0, 0)
    crashes: tuple[int, int] = (0, 0)
    completion_recorded: bool = False
    effects: int = 0
    saw_crash_before_commit: bool = False
    saw_crash_after_commit: bool = False
    saw_replay_return: bool = False


@dataclass(frozen=True)
class CrashReplayModelResult:
    protocol: str
    states_explored: int
    max_effects: int
    duplicate_counterexample: tuple[str, ...] | None
    crash_duplicate_counterexample: tuple[str, ...] | None
    crash_before_commit_witness: tuple[str, ...] | None
    crash_after_commit_witness: tuple[str, ...] | None


def _replace_stage(stages: tuple[int, int], worker: int, stage: int) -> tuple[int, int]:
    updated = list(stages)
    updated[worker] = stage
    return updated[0], updated[1]


def _transitions(state: ReplayState, *, atomic: bool):
    for worker, stage in enumerate(state.stages):
        if stage == 0:
            yield (
                f"worker-{worker}: verify",
                ReplayState(
                    stages=_replace_stage(state.stages, worker, 1),
                    nullifier_owner=state.nullifier_owner,
                    effects=state.effects,
                ),
            )
        elif stage == 1:
            if state.nullifier_owner is not None:
                yield (
                    f"worker-{worker}: replay-return",
                    ReplayState(
                        stages=_replace_stage(state.stages, worker, 4),
                        nullifier_owner=state.nullifier_owner,
                        effects=state.effects,
                    ),
                )
            elif atomic:
                yield (
                    f"worker-{worker}: atomic-reserve",
                    ReplayState(
                        stages=_replace_stage(state.stages, worker, 2),
                        nullifier_owner=worker,
                        effects=state.effects,
                    ),
                )
            else:
                yield (
                    f"worker-{worker}: check-empty",
                    ReplayState(
                        stages=_replace_stage(state.stages, worker, 2),
                        nullifier_owner=state.nullifier_owner,
                        effects=state.effects,
                    ),
                )
        elif stage == 2:
            owner = state.nullifier_owner
            if not atomic and owner is None:
                owner = worker
            yield (
                f"worker-{worker}: effect",
                ReplayState(
                    stages=_replace_stage(state.stages, worker, 3),
                    nullifier_owner=owner,
                    effects=state.effects + 1,
                ),
            )
        elif stage == 3:
            yield (
                f"worker-{worker}: record-result",
                ReplayState(
                    stages=_replace_stage(state.stages, worker, 4),
                    nullifier_owner=state.nullifier_owner,
                    effects=state.effects,
                ),
            )


def explore_replay_interleavings(*, atomic: bool) -> ReplayModelResult:
    initial = ReplayState()
    queue: deque[tuple[ReplayState, tuple[str, ...]]] = deque([(initial, tuple())])
    visited = {initial}
    max_effects = 0
    counterexample = None

    while queue:
        state, trace = queue.popleft()
        max_effects = max(max_effects, state.effects)
        if state.effects > 1 and counterexample is None:
            counterexample = trace
        for label, next_state in _transitions(state, atomic=atomic):
            if next_state not in visited:
                visited.add(next_state)
                queue.append((next_state, trace + (label,)))

    return ReplayModelResult(
        atomic=atomic,
        states_explored=len(visited),
        max_effects=max_effects,
        counterexample=counterexample,
    )


def _crash_transitions(state: CrashReplayState, *, protocol: str, max_crashes: int):
    for worker, stage in enumerate(state.stages):
        if stage == 0:
            yield (
                f"worker-{worker}: verify",
                CrashReplayState(
                    stages=_replace_stage(state.stages, worker, 1),
                    crashes=state.crashes,
                    completion_recorded=state.completion_recorded,
                    effects=state.effects,
                    saw_crash_before_commit=state.saw_crash_before_commit,
                    saw_crash_after_commit=state.saw_crash_after_commit,
                    saw_replay_return=state.saw_replay_return,
                ),
            )
        elif stage == 1:
            if state.completion_recorded:
                yield (
                    f"worker-{worker}: replay-return-recorded-result",
                    CrashReplayState(
                        stages=_replace_stage(state.stages, worker, 3),
                        crashes=state.crashes,
                        completion_recorded=True,
                        effects=state.effects,
                        saw_crash_before_commit=state.saw_crash_before_commit,
                        saw_crash_after_commit=state.saw_crash_after_commit,
                        saw_replay_return=True,
                    ),
                )
            elif protocol == "atomic-effect-record":
                yield (
                    f"worker-{worker}: atomic-commit-effect-and-result",
                    CrashReplayState(
                        stages=_replace_stage(state.stages, worker, 3),
                        crashes=state.crashes,
                        completion_recorded=True,
                        effects=state.effects + 1,
                        saw_crash_before_commit=state.saw_crash_before_commit,
                        saw_crash_after_commit=state.saw_crash_after_commit,
                        saw_replay_return=state.saw_replay_return,
                    ),
                )
            else:
                yield (
                    f"worker-{worker}: effect-before-result-record",
                    CrashReplayState(
                        stages=_replace_stage(state.stages, worker, 2),
                        crashes=state.crashes,
                        completion_recorded=False,
                        effects=state.effects + 1,
                        saw_crash_before_commit=state.saw_crash_before_commit,
                        saw_crash_after_commit=state.saw_crash_after_commit,
                        saw_replay_return=state.saw_replay_return,
                    ),
                )
        elif stage == 2:
            yield (
                f"worker-{worker}: record-result-after-effect",
                CrashReplayState(
                    stages=_replace_stage(state.stages, worker, 3),
                    crashes=state.crashes,
                    completion_recorded=True,
                    effects=state.effects,
                    saw_crash_before_commit=state.saw_crash_before_commit,
                    saw_crash_after_commit=state.saw_crash_after_commit,
                    saw_replay_return=state.saw_replay_return,
                ),
            )
        elif stage == 3:
            yield (
                f"worker-{worker}: return-result",
                CrashReplayState(
                    stages=_replace_stage(state.stages, worker, 4),
                    crashes=state.crashes,
                    completion_recorded=state.completion_recorded,
                    effects=state.effects,
                    saw_crash_before_commit=state.saw_crash_before_commit,
                    saw_crash_after_commit=state.saw_crash_after_commit,
                    saw_replay_return=state.saw_replay_return,
                ),
            )

        if stage in (1, 2, 3) and state.crashes[worker] < max_crashes:
            crash_kind = {
                1: "crash-before-commit",
                2: "crash-after-effect-before-result-record",
                3: "crash-after-commit-before-response",
            }[stage]
            yield (
                f"worker-{worker}: {crash_kind}",
                CrashReplayState(
                    stages=_replace_stage(state.stages, worker, 0),
                    crashes=_replace_stage(state.crashes, worker, state.crashes[worker] + 1),
                    completion_recorded=state.completion_recorded,
                    effects=state.effects,
                    saw_crash_before_commit=(state.saw_crash_before_commit or stage == 1),
                    saw_crash_after_commit=(state.saw_crash_after_commit or stage == 3),
                    saw_replay_return=state.saw_replay_return,
                ),
            )


def explore_crash_retries(
    *, protocol: str = "atomic-effect-record", max_crashes: int = 1
) -> CrashReplayModelResult:
    """Explore two concurrent attempts and bounded crash/retry interleavings.

    ``atomic-effect-record`` models the local SQLite boundary: the effect and
    its completion record become durable together. ``effect-before-record`` is
    a deliberate dual-write bug whose crash and concurrency traces can apply
    the effect more than once.
    """

    if protocol not in {"atomic-effect-record", "effect-before-record"}:
        raise ValueError(f"unsupported replay protocol: {protocol}")
    if max_crashes < 0:
        raise ValueError("max_crashes must be non-negative")

    initial = CrashReplayState()
    queue: deque[tuple[CrashReplayState, tuple[str, ...]]] = deque([(initial, tuple())])
    visited = {initial}
    max_effects = 0
    duplicate_counterexample = None
    crash_duplicate_counterexample = None
    crash_before_commit_witness = None
    crash_after_commit_witness = None

    while queue:
        state, trace = queue.popleft()
        crash_before_positions = [
            index for index, step in enumerate(trace) if "crash-before-commit" in step
        ]
        commit_positions = [
            index for index, step in enumerate(trace) if "atomic-commit-effect-and-result" in step
        ]
        crash_after_positions = [
            index
            for index, step in enumerate(trace)
            if "crash-after-commit-before-response" in step
        ]
        replay_positions = [
            index for index, step in enumerate(trace) if "replay-return-recorded-result" in step
        ]
        max_effects = max(max_effects, state.effects)
        if state.effects > 1 and duplicate_counterexample is None:
            duplicate_counterexample = trace
        if (
            state.effects > 1
            and crash_duplicate_counterexample is None
            and any("crash-after-effect-before-result-record" in step for step in trace)
        ):
            crash_duplicate_counterexample = trace
        if (
            crash_before_commit_witness is None
            and state.saw_crash_before_commit
            and state.completion_recorded
            and state.effects == 1
            and crash_before_positions
            and commit_positions
            and min(crash_before_positions) < min(commit_positions)
        ):
            crash_before_commit_witness = trace
        if (
            crash_after_commit_witness is None
            and state.saw_crash_after_commit
            and state.saw_replay_return
            and state.effects == 1
            and commit_positions
            and crash_after_positions
            and replay_positions
            and min(commit_positions) < min(crash_after_positions) < max(replay_positions)
        ):
            crash_after_commit_witness = trace

        for label, next_state in _crash_transitions(
            state, protocol=protocol, max_crashes=max_crashes
        ):
            if next_state not in visited:
                visited.add(next_state)
                queue.append((next_state, trace + (label,)))

    return CrashReplayModelResult(
        protocol=protocol,
        states_explored=len(visited),
        max_effects=max_effects,
        duplicate_counterexample=duplicate_counterexample,
        crash_duplicate_counterexample=crash_duplicate_counterexample,
        crash_before_commit_witness=crash_before_commit_witness,
        crash_after_commit_witness=crash_after_commit_witness,
    )
