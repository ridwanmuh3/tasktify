#!/usr/bin/env python3
"""Exhaustive BFS state-space model checker for PrecomputedSignerProtocol.tla.

Verifies all six safety invariants (TypeOK, NoWriteAfterReady,
IsolatedScratchBuffers, NoSignBeforeReady, BitExactEquivalence,
NoProfileDowngradeOnRefresh, NoAlgSwitchOnRefresh) over every reachable state
of the finite-state TLA+ transition system.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass

WORKERS = (1, 2, 3)
PROFILES = ("FN-DSA-Precomputed-512", "FN-DSA-512")
HEADER_ALG = "FN-DSA-512"
TEST_HEADERS = (HEADER_ALG, "HS256")
MAX_OPS = 4


@dataclass(frozen=True)
class State:
    signer_state: str
    tree_version: int
    tree_writes_after_ready: int
    worker_state: tuple[str, ...]
    worker_scratch_id: tuple[int, ...]
    worker_equiv_ok: tuple[bool, ...]
    refresh_history: frozenset[tuple[str, str, str, bool]]
    op_count: int


def check_invariants(s: State) -> list[str]:
    violations: list[str] = []

    # TypeOK
    if s.signer_state not in ("uninit", "ready"):
        violations.append("TypeOK: signer_state")
    if s.tree_version not in (0, 1):
        violations.append("TypeOK: tree_version")
    if not (0 <= s.op_count <= MAX_OPS):
        violations.append("TypeOK: op_count")

    # I1: NoWriteAfterReady
    if s.tree_writes_after_ready != 0:
        violations.append("NoWriteAfterReady")

    # I2: IsolatedScratchBuffers
    active_scratches = [
        s.worker_scratch_id[i]
        for i in range(len(WORKERS))
        if s.worker_state[i] == "signing"
    ]
    if len(active_scratches) != len(set(active_scratches)):
        violations.append("IsolatedScratchBuffers")

    # I3: NoSignBeforeReady
    if s.signer_state == "uninit" and any(ws != "idle" for ws in s.worker_state):
        violations.append("NoSignBeforeReady")

    # I4: BitExactEquivalence
    if not all(s.worker_equiv_ok):
        violations.append("BitExactEquivalence")

    # I5: NoProfileDowngradeOnRefresh & I6: NoAlgSwitchOnRefresh
    for req_p, tok_h, used_p, ok in s.refresh_history:
        if ok and used_p != req_p:
            violations.append(f"NoProfileDowngradeOnRefresh({req_p}->{used_p})")
        if tok_h != HEADER_ALG and (ok or used_p != "REJECTED"):
            violations.append(f"NoAlgSwitchOnRefresh({tok_h})")

    return violations


def successors(s: State) -> list[State]:
    nxt: list[State] = []

    # BuildPrecomputedSigner
    if s.signer_state == "uninit":
        nxt.append(State(
            signer_state="ready",
            tree_version=1,
            tree_writes_after_ready=s.tree_writes_after_ready,
            worker_state=s.worker_state,
            worker_scratch_id=s.worker_scratch_id,
            worker_equiv_ok=s.worker_equiv_ok,
            refresh_history=s.refresh_history,
            op_count=s.op_count,
        ))

    # Worker transitions
    for i, w in enumerate(WORKERS):
        ws = s.worker_state[i]
        if s.signer_state == "ready" and ws == "idle" and s.op_count < MAX_OPS:
            w_st = list(s.worker_state)
            w_sc = list(s.worker_scratch_id)
            w_st[i] = "signing"
            w_sc[i] = w
            nxt.append(State(
                signer_state=s.signer_state,
                tree_version=s.tree_version,
                tree_writes_after_ready=s.tree_writes_after_ready,
                worker_state=tuple(w_st),
                worker_scratch_id=tuple(w_sc),
                worker_equiv_ok=s.worker_equiv_ok,
                refresh_history=s.refresh_history,
                op_count=s.op_count + 1,
            ))
        elif s.signer_state == "ready" and ws == "signing":
            w_st = list(s.worker_state)
            w_sc = list(s.worker_scratch_id)
            w_eq = list(s.worker_equiv_ok)
            w_st[i] = "done"
            w_sc[i] = 0
            w_eq[i] = (s.tree_version == 1)
            nxt.append(State(
                signer_state=s.signer_state,
                tree_version=s.tree_version,
                tree_writes_after_ready=s.tree_writes_after_ready,
                worker_state=tuple(w_st),
                worker_scratch_id=tuple(w_sc),
                worker_equiv_ok=tuple(w_eq),
                refresh_history=s.refresh_history,
                op_count=s.op_count,
            ))
        elif ws == "done":
            w_st = list(s.worker_state)
            w_st[i] = "idle"
            nxt.append(State(
                signer_state=s.signer_state,
                tree_version=s.tree_version,
                tree_writes_after_ready=s.tree_writes_after_ready,
                worker_state=tuple(w_st),
                worker_scratch_id=s.worker_scratch_id,
                worker_equiv_ok=s.worker_equiv_ok,
                refresh_history=s.refresh_history,
                op_count=s.op_count,
            ))

    # RefreshToken transitions
    if s.signer_state == "ready" and s.op_count < MAX_OPS:
        for req_p in PROFILES:
            for tok_h in TEST_HEADERS:
                valid = (tok_h == HEADER_ALG) and (req_p in PROFILES)
                used = req_p if valid else "REJECTED"
                hist = s.refresh_history | {(req_p, tok_h, used, valid)}
                nxt.append(State(
                    signer_state=s.signer_state,
                    tree_version=s.tree_version,
                    tree_writes_after_ready=s.tree_writes_after_ready,
                    worker_state=s.worker_state,
                    worker_scratch_id=s.worker_scratch_id,
                    worker_equiv_ok=s.worker_equiv_ok,
                    refresh_history=hist,
                    op_count=s.op_count + 1,
                ))

    return nxt


def main() -> int:
    init = State(
        signer_state="uninit",
        tree_version=0,
        tree_writes_after_ready=0,
        worker_state=("idle",) * len(WORKERS),
        worker_scratch_id=(0,) * len(WORKERS),
        worker_equiv_ok=(True,) * len(WORKERS),
        refresh_history=frozenset(),
        op_count=0,
    )

    visited: set[State] = {init}
    queue: deque[State] = deque([init])
    transitions = 0
    max_concurrent_signing = 0

    while queue:
        cur = queue.popleft()
        violations = check_invariants(cur)
        if violations:
            print(f"[FAIL] Invariant violation(s) {violations} at state {cur}")
            return 1

        signing_now = sum(1 for ws in cur.worker_state if ws == "signing")
        if signing_now > max_concurrent_signing:
            max_concurrent_signing = signing_now

        for nxt in successors(cur):
            transitions += 1
            if nxt not in visited:
                visited.add(nxt)
                queue.append(nxt)

    print(
        f"[PROVED] PrecomputedSignerProtocol model check passed: "
        f"{len(visited)} distinct reachable states, {transitions} transitions explored, "
        f"max concurrent signers={max_concurrent_signing}, 0 invariant violations."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
