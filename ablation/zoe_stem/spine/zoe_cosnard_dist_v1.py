#!/usr/bin/env python3
"""
desktop/zoe_cosnard_dist_v1.py
Clean-room Python stdlib implementation of the mathematical and algorithmic
mechanisms from Michel Cosnard, Yves Robert, Patrice Quinton & Michel Raynal
(Eds.), *Parallel & Distributed Algorithms* (North-Holland, 1989).

Subsystems covered (all 4 parts, 341 pages, with verified errata corrections):
  1. Mattern (Ch. 3.6, pp. 215-226): Vector clocks, strict causal isomorphism,
     O(1) single-coordinate causality test (Thm. 11), consistent-cut lattice
     (Thms. 1-9), message-induced half-space exclusions, Parker version-vector
     reconciliation, and Non-FIFO White/Red Global Snapshot with exact
     deficiency counting (Sec. 11).
  2. Neiger & Toueg (Ch. 3.7, pp. 227-242): Synchronous fault-translation
     wrappers T_cg (Crash -> General Omission, 2 phases, n > 2t), 3-phase
     Reliable Broadcast (n > 3t) + cascading Validate for T_ga (General
     Omission -> Arbitrary), Non-Skipping Delayed-Delivery Logical Clocks
     S(A, L), and partially-synchronous clock / logical communication bounds
     Delta' = eps + (1 + rho) * Delta (Thms. 4-7).
  3. Jouvelot & Gifford FX-87 / FX-88 (Ch. 4.2, pp. 257-267): Polymorphic
     Type-and-Effect algebra with immutable region @=, region aliasing/union,
     Bernstein + order-sensitive channel (in r)/(out r) conflict detection,
     cobegin shared-write ban, scope-based Effect Masking, compiler
     optimization predicates, and bijective pure vector permutations.
  4. Delosme (Ch. 1.6, pp. 67-78) + Philippe & Saad (Ch. 1.4, pp. 33-48):
     Generalized Bareiss Algebraic Path Problem over non-commutative closed
     path algebras (with split triangular substitution & optimal schedule
     tau = (-1, 1, 2)), JAD sparse matrix-vector multiply, Lanczos
     tridiagonalization, and VMSEC divided-Sturm multisectioning eigensolver.
  5. Chretienne (Ch. 2.6, pp. 165-176) + Tel (Ch. 3.2, pp. 187-198) +
     Bermond & Konig (Ch. 3.3, pp. 199-210) + Akl & Dehne (Ch. 2.2, pp. 127-135):
     Condition (H), Colin O(n^2) duplication scheduler, Chretienne O(n^2)
     in-tree / FORK / TWO PATHS EXTENDED FORK schedulers, Tel Total Algorithms
     (totality verifier, 2NE-bounded GOSSIP, generic Mutual Exclusion +
     Resynch recovery), Bermond-Konig de Bruijn/Kautz polynomial matrix sum &
     D* orientation-reversal diameter, and Akl-Dehne M/D/1 queue stability.
  6. Irigoin & Triolet (Ch. 4.5, pp. 297-308) + Feautrier (Ch. 4.6, pp. 309-320)
     + Eisenbeis & Jalby (Ch. 4.8, pp. 329-341) + Pazat (Ch. 4.7, pp. 321-328):
     Polyhedral dependence cones & supernode partitioning (Thms. 1-3),
     Feautrier SCoP sequencing, exact adjacent loop interchange, Quast lexmax
     rewriting & PIP Algorithm N parametric Gomory cut step, Eisenbeis-Jalby
     bivaluated multigraph exact L_0 cycle ratio, k-unrolling (with G'
     non-constant distance fix), G(L) constrained graph & modulo reservation
     table, and Pazat O(n^3) Friendly-Greedy QAP process assignment.
  7. Unified Zoe + ABL∀TION bridges: evaluate_cosnard_distributed_audit() and
     analyze_cfg_cosnard_v1().

Constitutional invariants:
  advisory_only=True, clinical_action_authorized=False, cure_claim=False,
  wet_lab_validation_required=True, sentience_claimed=False,
  zoe_clone_claimed=False, l5_agi_qualified=False.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from fractions import Fraction
import hashlib
import json
import math
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    Generic,
    Hashable,
    Iterable,
    List,
    Literal,
    Mapping,
    Optional,
    Protocol,
    Sequence,
    Set,
    Tuple,
    TypeVar,
)

CONTRACT_COSNARD_V1: str = "zoe-cosnard-dist/v1"

CONSTITUTIONAL_INVARIANTS_COSNARD: Dict[str, Any] = {
    "advisory_only": True,
    "clinical_action_authorized": False,
    "cure_claim": False,
    "wet_lab_validation_required": True,
    "sentience_claimed": False,
    "zoe_clone_claimed": False,
    "l5_agi_qualified": False,
}

# ============================================================================
# 1. MATTERN (Ch. 3.6, pp. 215-226): Vector Clocks, Consistent Cuts, &
#    Non-FIFO Two-Color White/Red Global Snapshots with Deficiency Counting
# ============================================================================

Vector = Tuple[int, ...]
MATTERN_DEFAULT_TICK: int = 1
MATTERN_WHITE: int = 0
MATTERN_RED: int = 1


def vc_zero(n: int) -> Vector:
    if n <= 0:
        raise ValueError("Vector clock dimension n must be > 0 (Mattern Thm. 7)")
    return (0,) * n


def vc_tick(v: Sequence[int], pid: int, d: int = MATTERN_DEFAULT_TICK) -> Vector:
    """Mattern Sec. 7: tick occurs before event action; pid is 0-based."""
    if d <= 0:
        raise ValueError("Tick increment d must be > 0")
    out = list(v)
    out[pid] += d
    return tuple(out)


def vc_sup(u: Sequence[int], v: Sequence[int]) -> Vector:
    """Lattice join sup(u, v)[k] = max(u[k], v[k]) (Thm. 7)."""
    if len(u) != len(v):
        raise ValueError("Vector clocks must have identical dimension")
    return tuple(max(a, b) for a, b in zip(u, v))


def vc_inf(u: Sequence[int], v: Sequence[int]) -> Vector:
    """Lattice meet inf(u, v)[k] = min(u[k], v[k]) (Thm. 7)."""
    if len(u) != len(v):
        raise ValueError("Vector clocks must have identical dimension")
    return tuple(min(a, b) for a, b in zip(u, v))


def vc_receive(
    local_v: Sequence[int],
    msg_v: Sequence[int],
    pid: int,
    d: int = MATTERN_DEFAULT_TICK,
) -> Vector:
    """Mattern Sec. 7 receive update: tick own coordinate then componentwise sup."""
    return vc_sup(vc_tick(local_v, pid, d), msg_v)


def vc_le(u: Sequence[int], v: Sequence[int]) -> bool:
    """Def. 4: u <= v iff forall i: u[i] <= v[i]."""
    return len(u) == len(v) and all(a <= b for a, b in zip(u, v))


def vc_lt(u: Sequence[int], v: Sequence[int]) -> bool:
    """Def. 4 / Thm. 10: u < v iff u <= v and u != v (isomorphic to e < e')."""
    return vc_le(u, v) and any(a < b for a, b in zip(u, v))


def vc_concurrent(u: Sequence[int], v: Sequence[int]) -> bool:
    """Def. 4 / Thm. 10: u || v iff not(u < v) and not(v < u) (not transitive)."""
    return not vc_lt(u, v) and not vc_lt(v, u)


def vc_happens_before_o1(
    c_e: Sequence[int],
    proc_e: int,
    c_e_prime: Sequence[int],
    distinct_events: bool = True,
) -> bool:
    """
    Mattern Theorem 11 O(1) single-coordinate causality test:
    For distinct events e != e' with e occurring at process proc_e,
    e < e' iff C(e)[proc_e] <= C(e')[proc_e].
    """
    if not distinct_events:
        return False
    return c_e[proc_e] <= c_e_prime[proc_e]


def cut_global_time(cut_vectors: Sequence[Sequence[int]]) -> Vector:
    """Def. 5: t_X = sup(C(c_1), ..., C(c_n))."""
    if not cut_vectors:
        raise ValueError("cut_vectors must be non-empty")
    acc = tuple(int(x) for x in cut_vectors[0])
    for vec in cut_vectors[1:]:
        acc = vc_sup(acc, tuple(int(x) for x in vec))
    return acc


def is_consistent_cut(cut_vectors: Sequence[Sequence[int]]) -> bool:
    """
    Mattern Theorem 6: Cut X with per-process cut timestamps C(c_1)...C(c_n)
    is consistent iff sup(C(c_1), ..., C(c_n)) == (C(c_1)[0], ..., C(c_n)[n-1]).
    """
    n = len(cut_vectors)
    if n == 0 or any(len(v) != n for v in cut_vectors):
        return False
    diag = tuple(int(cut_vectors[i][i]) for i in range(n))
    return cut_global_time(cut_vectors) == diag


def cut_lattice_sup_inf(
    cut_a: Sequence[Sequence[int]],
    cut_b: Sequence[Sequence[int]],
) -> Tuple[Tuple[Vector, ...], Tuple[Vector, ...]]:
    """Mattern Thms. 1, 2, 7, 8, 9: consistent cuts form a sublattice under sup/inf."""
    sup_cut = tuple(vc_sup(a, b) for a, b in zip(cut_a, cut_b))
    inf_cut = tuple(vc_inf(a, b) for a, b in zip(cut_a, cut_b))
    return sup_cut, inf_cut


def satisfies_message_restriction(
    global_vec: Sequence[int],
    src: int,
    send_t: int,
    dst: int,
    recv_t: int,
) -> bool:
    """Sec. 8 (p. 223): message (src, send_t) -> (dst, recv_t) forbids C[src] < send_t and C[dst] >= recv_t."""
    return not (global_vec[src] < send_t and global_vec[dst] >= recv_t)


def reconcile_version_vectors(
    u: Sequence[int],
    v: Sequence[int],
) -> Tuple[bool, Optional[Vector]]:
    """Sec. 10 (p. 224) Parker Version Vectors: returns (conflict, reconciled_or_none)."""
    tu, tv = tuple(int(x) for x in u), tuple(int(x) for x in v)
    if tu == tv:
        return (False, tu)
    if vc_concurrent(tu, tv):
        return (True, None)
    return (False, vc_sup(tu, tv))


@dataclass
class MatternSnapshotProcess:
    """
    Mattern Sec. 11 (pp. 225-226) Non-FIFO Two-Color Global Snapshot Process
    with atomic deficiency counting (control messages excluded from counter).
    """

    pid: int
    n_procs: int
    color: int = MATTERN_WHITE
    deficiency_counter: int = 0
    vclock: Vector = field(init=False)
    snapshotted_state: Optional[Dict[str, Any]] = None
    in_transit_copies: List[Any] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.vclock = vc_zero(self.n_procs)

    def send_basic(self, payload: Any) -> Tuple[int, Vector, Any]:
        """Send a basic application message tagged with current color and vector clock."""
        self.vclock = vc_tick(self.vclock, self.pid)
        self.deficiency_counter += 1
        return (self.color, self.vclock, payload)

    def initiate_snapshot(
        self,
        local_state: Mapping[str, Any],
        active_post_color: int = MATTERN_RED,
    ) -> Dict[str, Any]:
        """Initiator flips to post-snapshot color and records local state + deficiency."""
        self.vclock = vc_tick(self.vclock, self.pid)
        self.color = active_post_color
        self.snapshotted_state = {
            "pid": self.pid,
            "state": dict(local_state),
            "deficiency": int(self.deficiency_counter),
            "vclock": list(self.vclock),
            "color": self.color,
        }
        return self.snapshotted_state

    def receive_control_warning(
        self,
        msg_color: int,
        local_state: Mapping[str, Any],
        active_post_color: int = MATTERN_RED,
    ) -> Optional[Dict[str, Any]]:
        """Control/warning messages flip color & snapshot WITHOUT touching deficiency_counter."""
        if self.color != active_post_color and msg_color == active_post_color:
            self.color = active_post_color
            self.snapshotted_state = {
                "pid": self.pid,
                "state": dict(local_state),
                "deficiency": int(self.deficiency_counter),
                "vclock": list(self.vclock),
                "color": self.color,
            }
            return self.snapshotted_state
        return None

    def receive_basic(
        self,
        msg_color: int,
        msg_vclock: Sequence[int],
        payload: Any,
        local_state: Mapping[str, Any],
        active_post_color: int = MATTERN_RED,
    ) -> Tuple[Optional[Dict[str, Any]], Optional[Any]]:
        """
        Non-FIFO basic message receipt (Mattern pp. 225-226):
        - If pre-snapshot process receives post-snapshot message: flip color and
          snapshot BEFORE decrementing deficiency_counter and applying receive.
        - If post-snapshot process receives pre-snapshot message: forward copy as
          an in-transit message crossing the cut.
        """
        snapshot_out: Optional[Dict[str, Any]] = None
        in_transit_out: Optional[Any] = None
        if self.color != active_post_color and msg_color == active_post_color:
            self.color = active_post_color
            self.snapshotted_state = {
                "pid": self.pid,
                "state": dict(local_state),
                "deficiency": int(self.deficiency_counter),
                "vclock": list(self.vclock),
                "color": self.color,
            }
            snapshot_out = self.snapshotted_state
        elif self.color == active_post_color and msg_color != active_post_color:
            in_transit_out = payload
            self.in_transit_copies.append(payload)

        self.vclock = vc_receive(self.vclock, msg_vclock, self.pid)
        self.deficiency_counter -= 1
        return (snapshot_out, in_transit_out)


class MatternNonFifoSnapshotCoordinator:
    """Coordinates consecutive zero-reinit modulo-2 Mattern global snapshots."""

    def __init__(self, n_procs: int) -> None:
        if n_procs <= 0:
            raise ValueError("n_procs must be > 0")
        self.n_procs = n_procs
        self.active_post_color: int = MATTERN_RED
        self.run_index: int = 0
        self.snapshots: Dict[int, Dict[str, Any]] = {}
        self.in_transit: List[Any] = []

    def record_snapshot(self, snap: Mapping[str, Any]) -> None:
        self.snapshots[int(snap["pid"])] = dict(snap)

    def record_in_transit(self, payload: Any) -> None:
        self.in_transit.append(payload)

    @property
    def expected_in_transit(self) -> int:
        return sum(int(s["deficiency"]) for s in self.snapshots.values())

    def is_complete(self) -> bool:
        return (
            len(self.snapshots) == self.n_procs
            and len(self.in_transit) == self.expected_in_transit
        )

    def finalize_and_advance_color(self) -> Dict[str, Any]:
        """Seal completed snapshot with SHA-384 receipt and flip WHITE/RED roles."""
        if not self.is_complete():
            raise ValueError(
                f"Snapshot incomplete: {len(self.snapshots)}/{self.n_procs} local states, "
                f"{len(self.in_transit)}/{self.expected_in_transit} in-transit messages"
            )
        ordered = [self.snapshots[i] for i in range(self.n_procs)]
        cut_vecs = [tuple(int(x) for x in s["vclock"]) for s in ordered]
        consistent = is_consistent_cut(cut_vecs)
        self.run_index += 1
        report = {
            "contract": CONTRACT_COSNARD_V1,
            "run_index": self.run_index,
            "post_color": "RED" if self.active_post_color == MATTERN_RED else "WHITE",
            "n_procs": self.n_procs,
            "total_deficiency": self.expected_in_transit,
            "in_transit_count": len(self.in_transit),
            "in_transit_messages": list(self.in_transit),
            "cut_vectors": [list(v) for v in cut_vecs],
            "consistent_cut_valid": consistent,
        }
        canonical = json.dumps(report, sort_keys=True, separators=(",", ":")).encode("utf-8")
        report["receipt_sha384"] = hashlib.sha384(canonical).hexdigest()
        # Zero-reinitialization modulo-2 toggle for the next snapshot run (p. 226)
        self.active_post_color ^= 1
        self.snapshots.clear()
        self.in_transit.clear()
        return report


# ============================================================================
# 2. NEIGER & TOUEG (Ch. 3.7, pp. 227-242): Fault-Tolerance Translations,
#    Reliable Broadcast, Cascading Validate, & Non-Skipping / Approx Clocks
# ============================================================================

class _NoMsgSentinel:
    def __repr__(self) -> str:
        return "M_BOT"


M_BOT = _NoMsgSentinel()

PHASE_MULT_CG: int = 2
PHASE_MULT_GA_3PHASE: int = 3
PHASE_MULT_GA_2PHASE: int = 2
PHASE_MULT_FULL_3T: int = PHASE_MULT_CG * PHASE_MULT_GA_3PHASE
PHASE_MULT_FULL_4T: int = PHASE_MULT_CG * PHASE_MULT_GA_2PHASE


def check_cg_bound(n: int, t: int) -> None:
    """Neiger & Toueg Sec. 2.4 & 2.6: T_cg requires n > 2t (tight)."""
    if not (n > 2 * t and t >= 0):
        raise ValueError(f"T_cg requires n > 2t (got n={n}, t={t})")


def check_ga_bound(n: int, t: int, phases: int = 3) -> None:
    """Neiger & Toueg Sec. 2.5.4 & 2.6: 3-phase RB requires n > 3t; 2-phase requires n > 4t."""
    if phases not in (2, 3):
        raise ValueError("phases must be 2 or 3")
    mult = 3 if phases == 3 else 4
    if not (n > mult * t and t >= 0):
        raise ValueError(f"T_ga ({phases}-phase RB) requires n > {mult}t (got n={n}, t={t})")


def t_cg_phase2_step(
    p: Hashable,
    n: int,
    t: int,
    own_msg: Any,
    echoes: Mapping[Hashable, Mapping[Hashable, Any]],
    peers: Sequence[Hashable],
) -> Tuple[bool, Dict[Hashable, Any]]:
    """
    Neiger & Toueg Fig. 2 (p. 231): Phase 2i of T_cg (Crash -> General Omission).
    Returns (halted, rcvd).
    Checks matching_echoes < n - t EVEN WHEN own_msg is M_BOT to preserve
    [FAULTY-RECIPIENT] on silent rounds.
    """
    check_cg_bound(n, t)
    rcvd: Dict[Hashable, Any] = {}
    for q in peers:
        val: Any = M_BOT
        for relayed in echoes.values():
            cand = relayed.get(q, M_BOT)
            if cand is not M_BOT:
                val = cand
                break
        rcvd[q] = val

    matching_echoes = sum(
        1 for relayed in echoes.values() if relayed.get(p, M_BOT) == own_msg
    )
    halted = matching_echoes < (n - t)
    return (halted, rcvd)


@dataclass
class ReliableBroadcastInstance:
    """
    Neiger & Toueg Fig. 5 (p. 235): 3-phase Reliable Broadcast RB(i, p, m)
    for n > 3t with distinct-sender quorums (n - t) and (n - 2t).
    """

    round_i: int
    sender_p: Hashable
    n: int
    t: int
    echo_senders: Dict[Any, Set[Hashable]] = field(default_factory=dict)
    rdy_senders: Dict[Any, Set[Hashable]] = field(default_factory=dict)
    sent_rdy: Set[Any] = field(default_factory=set)
    accepted: Set[Any] = field(default_factory=set)

    def __post_init__(self) -> None:
        check_ga_bound(self.n, self.t, phases=3)

    def filter_phase_3i_minus_1(self, init_msgs_from_p: Sequence[Any]) -> Optional[Any]:
        """Equivocation filter: echo m iff p sent exactly one distinct m in phase 3i - 2."""
        distinct = set(init_msgs_from_p)
        if len(distinct) == 1:
            return next(iter(distinct))
        return None

    def record_echo(self, from_q: Hashable, m: Any) -> None:
        self.echo_senders.setdefault(m, set()).add(from_q)

    def record_rdy(self, from_q: Hashable, m: Any) -> None:
        self.rdy_senders.setdefault(m, set()).add(from_q)

    def phase_3i_rdy_to_send(self) -> List[Any]:
        """Phase 3i quorum: >= n - t distinct ECHO senders."""
        out: List[Any] = []
        for m, senders in self.echo_senders.items():
            if len(senders) >= self.n - self.t and m not in self.sent_rdy:
                self.sent_rdy.add(m)
                out.append(m)
        return out

    def later_phase_rdy_to_send(self) -> List[Any]:
        """Phases i' > 3i amplification quorum: >= n - 2t distinct RDY senders."""
        out: List[Any] = []
        for m, senders in self.rdy_senders.items():
            if len(senders) >= self.n - 2 * self.t and m not in self.sent_rdy:
                self.sent_rdy.add(m)
                out.append(m)
        return out

    def check_accepts(self) -> List[Any]:
        """Accept quorum: >= n - t distinct RDY senders (phase 3i or i' > 3i)."""
        newly_accepted: List[Any] = []
        for m, senders in self.rdy_senders.items():
            if len(senders) >= self.n - self.t and m not in self.accepted:
                self.accepted.add(m)
                newly_accepted.append(m)
        return newly_accepted


def validate_vrb_round(
    round_i: int,
    peers: Sequence[Hashable],
    accepted_rb: Iterable[Tuple[int, Hashable, Any]],
    valid_set: Set[Tuple[int, Hashable, Any]],
    mu_g: Callable[[int, Hashable, Any], Any],
    delta_g: Callable[[int, Hashable, Mapping[Hashable, Any]], Any],
) -> Set[Tuple[int, Hashable, Any]]:
    """
    Neiger & Toueg Fig. 4 (p. 234): Cascading Validate for T_ga.
    Sweeps j = 1 .. round_i in ascending order so delayed RB relays validate.
    """
    accepted_list = list(accepted_rb)
    for j, q, payload in accepted_list:
        if j != 1:
            continue
        m, s = payload
        if (1, q, m) not in valid_set and m == mu_g(1, q, s):
            valid_set.add((1, q, m))
    for j in range(2, round_i + 1):
        for r_idx, q, payload in accepted_list:
            if r_idx != j:
                continue
            m, s, v_map = payload
            if (j, q, m) in valid_set:
                continue
            if m != mu_g(j, q, s):
                continue
            if s != delta_g(j - 1, q, v_map):
                continue
            if all(
                v_map.get(r, M_BOT) is M_BOT or (j - 1, r, v_map[r]) in valid_set
                for r in peers
            ):
                valid_set.add((j, q, m))
    return valid_set


@dataclass
class NonSkippingLogicalClock:
    """Neiger & Toueg Sec. 3.3.1-3.3.2 (p. 237): S(A, L) delayed-delivery clock."""

    clock: int = 0
    pending: List[Tuple[int, Any]] = field(default_factory=list)

    def tick_action(self) -> int:
        self.clock += 1
        return self.clock

    def stamp_outgoing(self, payload: Any) -> Tuple[int, Any]:
        return (self.clock, payload)

    def buffer_incoming(self, sender_ts: int, payload: Any) -> None:
        self.pending.append((int(sender_ts), payload))

    def deliverable_messages(self) -> List[Tuple[int, Any]]:
        """Strict inequality ts < clock preserves causal order under RT(H) (Thm. 4-5)."""
        ready = [item for item in self.pending if item[0] < self.clock]
        self.pending = [item for item in self.pending if item[0] >= self.clock]
        return ready


def effective_sync_delay(delta: float, rho: float, eps: float) -> float:
    """Neiger & Toueg Sec. 3.4.2 (p. 239): Delta' = eps + (1 + rho) * Delta."""
    if delta < 0.0 or rho < 0.0 or eps < 0.0:
        raise ValueError("delta, rho, and eps must be non-negative")
    return eps + (1.0 + rho) * delta


def discrete_sync_delay_bound(delta: float, rho: float, eps: float) -> int:
    return math.ceil(effective_sync_delay(delta, rho, eps))


def check_clock_drift(
    c_t1: float,
    c_t2: float,
    t1: float,
    t2: float,
    rho: float,
    tol: float = 1e-12,
) -> bool:
    """Sec. 3.4.1 (p. 239): (1 + rho)^(-1) <= (C(t1)-C(t2))/(t1-t2) <= (1 + rho)."""
    if t1 == t2:
        raise ValueError("t1 and t2 must be distinct")
    if rho < 0.0:
        raise ValueError("rho must be non-negative")
    rate = (c_t1 - c_t2) / (t1 - t2)
    return (1.0 / (1.0 + rho)) - tol <= rate <= (1.0 + rho) + tol


def check_logical_comm_delivery(
    c_send: float,
    c_deliver: float,
    delta: float,
    rho: float,
    eps: float,
) -> bool:
    """Thms. 6 & 7 (p. 239): c_s < c_d <= c_s + ceil(Delta')."""
    upper = c_send + discrete_sync_delay_bound(delta, rho, eps)
    return c_send < c_deliver <= upper


# ============================================================================
# 3. JOUVELOT & GIFFORD FX-87 / FX-88 (Ch. 4.2, pp. 257-267):
#    Polymorphic Type-and-Effect Algebra, Channel Order-Sensitivity, & Masking
# ============================================================================

IMMUTABLE_REGION: str = "@="
FX_EFFECT_KINDS: FrozenSet[str] = frozenset({"read", "write", "alloc", "in", "out"})


class EffectTypeError(ValueError):
    """Raised on static FX-87/FX-88 region-effect violations (e.g. write @=)."""


@dataclass(frozen=True)
class FXRegion:
    name: str
    kind: Literal["immutable", "concrete", "abstract", "union"] = "concrete"
    members: Tuple["FXRegion", ...] = ()

    @classmethod
    def immutable(cls) -> "FXRegion":
        return cls(name=IMMUTABLE_REGION, kind="immutable")

    @classmethod
    def concrete(cls, name: str) -> "FXRegion":
        if name == IMMUTABLE_REGION:
            return cls.immutable()
        return cls(name=name, kind="concrete")

    @classmethod
    def abstract(cls, var_name: str) -> "FXRegion":
        return cls(name=var_name, kind="abstract")

    @classmethod
    def runion(cls, *parts: "FXRegion") -> "FXRegion":
        flat: List[FXRegion] = []
        for p in parts:
            if p.kind == "union":
                flat.extend(p.members)
            else:
                flat.append(p)
        uniq = tuple(dict.fromkeys(flat))
        if len(uniq) == 1:
            return uniq[0]
        label = "(runion " + " ".join(r.name for r in uniq) + ")"
        return cls(name=label, kind="union", members=uniq)

    def atoms(self) -> FrozenSet["FXRegion"]:
        if self.kind == "union":
            out: Set[FXRegion] = set()
            for m in self.members:
                out.update(m.atoms())
            return frozenset(out)
        return frozenset({self})


def regions_alias(r1: FXRegion, r2: FXRegion) -> bool:
    """
    FX-87 aliasing predicate (pp. 258-259):
    r1 and r2 alias iff their atomic region sets intersect.
    Distinct abstract region variables are mutually non-aliasing by projection invariant.
    """
    return not r1.atoms().isdisjoint(r2.atoms())


@dataclass(frozen=True)
class AtomicEffect:
    kind: Literal["read", "write", "alloc", "in", "out"]
    region: FXRegion

    def __post_init__(self) -> None:
        if self.kind not in FX_EFFECT_KINDS:
            raise EffectTypeError(f"Unknown FX effect kind: {self.kind!r}")
        if self.kind == "write" and any(a.kind == "immutable" for a in self.region.atoms()):
            raise EffectTypeError("FX-87 prohibits (write @=) on immutable region @=")


def maxeff(*effect_sets: Iterable[AtomicEffect]) -> FrozenSet[AtomicEffect]:
    """
    FX-87/FX-88 effect join (pp. 258-259):
    - Rejects (write @=) via AtomicEffect invariant.
    - Discards (read @=) and (alloc @=) (simplifying to pure).
    """
    out: Set[AtomicEffect] = set()
    for eff_set in effect_sets:
        for eff in eff_set:
            if eff.region.kind == "immutable" and eff.kind in ("read", "alloc"):
                continue
            out.add(eff)
    return frozenset(out)


def effects_interfere(
    e1: Iterable[AtomicEffect],
    e2: Iterable[AtomicEffect],
    mode: Literal["implicit", "cobegin"] = "implicit",
) -> bool:
    """
    FX-87/FX-88 interference check (pp. 258, 263-264):
    - mode='implicit': Bernstein write vs read/write collision OR two aliased (in r)
      channel receives (order-sensitive FIFO dequeue).
    - mode='cobegin': forbids ANY write in one branch aliasing ANY region touched
      by the other branch (bans shared-memory races while permitting channel in/out).
    """
    s1 = maxeff(e1)
    s2 = maxeff(e2)
    if mode == "cobegin":
        for a in s1:
            for b in s2:
                if not regions_alias(a.region, b.region):
                    continue
                if a.kind == "write" or b.kind == "write":
                    return True
        return False

    for a in s1:
        for b in s2:
            if not regions_alias(a.region, b.region):
                continue
            if a.kind == "write" and b.kind in ("read", "write"):
                return True
            if b.kind == "write" and a.kind in ("read", "write"):
                return True
            # FX-88 p. 264: two (in r) effects on aliased channel regions conflict
            if a.kind == "in" and b.kind == "in":
                return True
    return False


def mask_effects(
    effects: Iterable[AtomicEffect],
    return_type_regions: Iterable[FXRegion],
    free_var_regions: Iterable[FXRegion],
) -> FrozenSet[AtomicEffect]:
    """
    FX-87/FX-88 Effect Masking (pp. 259, 264):
    An effect on region r is observable iff r aliases a region present in the
    return type or in the free variables of the expression; local scratch
    alloc/read/write/in/out effects are masked (hidden).
    """
    observable = list(return_type_regions) + list(free_var_regions)
    kept: Set[AtomicEffect] = set()
    for eff in maxeff(effects):
        if any(regions_alias(eff.region, obs) for obs in observable):
            kept.add(eff)
    return frozenset(kept)


def check_fx_optimizations(
    effects: Iterable[AtomicEffect],
    masked_alloc_regions: Iterable[FXRegion] = (),
) -> Dict[str, Any]:
    """FX-87 Sec. 2 five effect-driven compiler optimization predicates (p. 259)."""
    norm = maxeff(effects)
    kinds = {e.kind for e in norm}
    return {
        "is_pure": len(norm) == 0,
        "dce_safe": kinds.issubset({"alloc", "read"}),
        "cse_safe_if_no_aliased_write": kinds.issubset({"read"}),
        "memoize_safe": len(norm) == 0,
        "vector_op_safe": len(norm) == 0,
        "stack_alloc_regions": sorted(r.name for r in masked_alloc_regions),
    }


def make_permutation(low: int, high: int, fn: Callable[[int], int]) -> Dict[int, int]:
    """FX-88 Sec. 4.1 (p. 261): validates bijectivity of f on integer interval [low, high]."""
    if high < low:
        raise ValueError("high must be >= low")
    domain = list(range(low, high + 1))
    mapping = {i: int(fn(i)) for i in domain}
    if set(mapping.values()) != set(domain):
        raise ValueError("Permutation function must be bijective on [low, high]")
    return mapping


def permute_vector(vec: Sequence[Any], perm: Mapping[int, int], low: int = 0) -> List[Any]:
    """FX-88 indexing law (pp. 261-262): (permute v p)[i] = v[p[i]]."""
    return [vec[perm[i] - low] for i in range(low, low + len(vec))]


# ============================================================================
# 4. DELOSME (Ch. 1.6, pp. 67-78) & PHILIPPE-SAAD (Ch. 1.4, pp. 33-48):
#    Generalized Bareiss Algebraic Path Problem & Sparse Spectral Solvers
# ============================================================================

T = TypeVar("T")


class PathAlgebra(Protocol[T]):
    zero: T
    one: T

    def join(self, x: T, y: T) -> T: ...
    def mul(self, x: T, y: T) -> T: ...
    def star(self, x: T) -> T: ...


class ShortestPathAlgebra:
    """Delosme p. 69 #1: (Z u {inf}, min, +, inf, 0)."""

    zero: float = math.inf
    one: float = 0.0

    def join(self, x: float, y: float) -> float:
        return x if x <= y else y

    def mul(self, x: float, y: float) -> float:
        if math.isinf(x) or math.isinf(y):
            return math.inf
        return x + y

    def star(self, x: float) -> float:
        if x < 0.0:
            raise ValueError(f"Unstable negative cycle weight in shortest-path closure: {x}")
        return 0.0


class ReachabilityAlgebra:
    """Delosme p. 69 #3: ({0, 1}, max, min, 0, 1)."""

    zero: int = 0
    one: int = 1

    def join(self, x: int, y: int) -> int:
        return 1 if (x or y) else 0

    def mul(self, x: int, y: int) -> int:
        return 1 if (x and y) else 0

    def star(self, x: int) -> int:
        return 1


class CriticalPathAlgebra:
    """Delosme p. 69 #2: (Z u {-inf}, max, +, -inf, 0)."""

    zero: float = -math.inf
    one: float = 0.0

    def join(self, x: float, y: float) -> float:
        return x if x >= y else y

    def mul(self, x: float, y: float) -> float:
        if math.isinf(x) or math.isinf(y):
            return -math.inf
        return x + y

    def star(self, x: float) -> float:
        if x > 0.0:
            raise ValueError(f"Unstable positive cycle weight in critical-path closure: {x}")
        return 0.0


def delosme_bareiss_reduce(
    alg: PathAlgebra[T],
    A: Sequence[Sequence[T]],
    B: Sequence[Sequence[T]],
) -> Tuple[List[List[T]], List[List[T]], List[List[T]], List[List[T]]]:
    """
    Delosme (1989) Sec. 4 (pp. 72-75) Generalized Bareiss Simultaneous
    Reduction to Lower (A_top) and Upper (A_bot) Triangular Systems.
    Double-buffers step k-1 -> k and preserves non-commutative product order.
    """
    n = len(A)
    if n == 0 or any(len(row) != n for row in A):
        raise ValueError("A must be a non-empty square matrix")
    if len(B) != n:
        raise ValueError("B row count must equal len(A)")
    p_cols = len(B[0]) if B else 0

    top_a = [list(row) for row in A]
    bot_a = [list(row) for row in A]
    top_b = [list(row) for row in B]
    bot_b = [list(row) for row in B]

    for k in range(1, n):
        nxt_top_a = [list(row) for row in top_a]
        nxt_bot_a = [list(row) for row in bot_a]
        nxt_top_b = [list(row) for row in top_b]
        nxt_bot_b = [list(row) for row in bot_b]

        for i in range(0, n - k):
            ipk = i + k
            piv_top = top_a[i][ipk]
            piv_bot = bot_a[ipk][i]
            star_bot = alg.star(bot_a[ipk][ipk])
            star_top = alg.star(top_a[i][i])
            factor_top = alg.mul(piv_top, star_bot)
            factor_bot = alg.mul(piv_bot, star_top)

            nxt_top_a[i][ipk] = alg.zero
            nxt_bot_a[ipk][i] = alg.zero

            for j in list(range(0, i + 1)) + list(range(ipk + 1, n)):
                nxt_top_a[i][j] = alg.join(top_a[i][j], alg.mul(factor_top, bot_a[ipk][j]))
                nxt_bot_a[ipk][j] = alg.join(bot_a[ipk][j], alg.mul(factor_bot, top_a[i][j]))

            for c in range(p_cols):
                nxt_top_b[i][c] = alg.join(top_b[i][c], alg.mul(factor_top, bot_b[ipk][c]))
                nxt_bot_b[ipk][c] = alg.join(bot_b[ipk][c], alg.mul(factor_bot, top_b[i][c]))

        top_a, bot_a = nxt_top_a, nxt_bot_a
        top_b, bot_b = nxt_top_b, nxt_bot_b

    return (top_a, top_b, bot_a, bot_b)


def delosme_bareiss_solve(
    alg: PathAlgebra[T],
    A: Sequence[Sequence[T]],
    B: Sequence[Sequence[T]],
) -> List[List[T]]:
    """
    Delosme Sec. 4 (pp. 74-75): Generalized Bareiss reduction + split
    forward/backward triangular substitution solving x = A x v B.
    """
    n = len(A)
    p_cols = len(B[0]) if B else 0
    L, b_top, U, b_bot = delosme_bareiss_reduce(alg, A, B)
    mid = n // 2
    X: List[List[T]] = [[alg.zero] * p_cols for _ in range(n)]

    for c in range(p_cols):
        # Top half: forward substitution on lower-triangular L
        for i in range(0, mid):
            acc = b_top[i][c]
            for j in range(0, i):
                acc = alg.join(acc, alg.mul(L[i][j], X[j][c]))
            X[i][c] = alg.mul(alg.star(L[i][i]), acc)
        # Bottom half: back substitution on upper-triangular U
        for i in range(n - 1, mid - 1, -1):
            acc = b_bot[i][c]
            for j in range(i + 1, n):
                acc = alg.join(acc, alg.mul(U[i][j], X[j][c]))
            X[i][c] = alg.mul(alg.star(U[i][i]), acc)
    return X


DELOSME_TAU_OPT: Tuple[int, int, int] = (-1, 1, 2)
DELOSME_DM_PROJ: Tuple[int, int, int] = (1, 1, 2)


def verify_delosme_schedule(
    tau: Tuple[int, int, int] = DELOSME_TAU_OPT,
) -> Dict[str, Any]:
    """Delosme Sec. 5 (pp. 77-78): verify schedule constraints & 4x compression."""
    t0, t1, t2 = tau
    valid = (t0 + t2 > 0) and (t2 > 0) and (t1 > 0) and (t0 + t1 == 0)
    compression = (
        DELOSME_DM_PROJ[0] * t0 + DELOSME_DM_PROJ[1] * t1 + DELOSME_DM_PROJ[2] * t2
    )
    return {
        "tau": list(tau),
        "valid": valid,
        "latency_coeff_n": t0 + t1 + t2,
        "rhs_coeff_p": t1,
        "compression_factor": compression,
    }


def jad_compress(matrix: Sequence[Sequence[float]], tol: float = 0.0) -> Dict[str, Any]:
    """Philippe & Saad (p. 36) descending-degree Jagged Diagonal (JAD) sparse format."""
    n = len(matrix)
    rows_nz: List[Tuple[int, List[Tuple[int, float]]]] = []
    for i, row in enumerate(matrix):
        entries = [(j, float(v)) for j, v in enumerate(row) if abs(float(v)) > tol]
        rows_nz.append((i, entries))
    rows_nz.sort(key=lambda item: (-len(item[1]), item[0]))
    perm = [item[0] for item in rows_nz]
    max_deg = len(rows_nz[0][1]) if rows_nz else 0
    dj: List[float] = []
    ja: List[int] = []
    ia: List[int] = [0]
    for k in range(max_deg):
        for _, entries in rows_nz:
            if k < len(entries):
                col, val = entries[k]
                ja.append(col)
                dj.append(val)
        ia.append(len(dj))
    return {"n": n, "perm": perm, "dj": dj, "ja": ja, "ia": ia}


def jad_spmv(jad: Mapping[str, Any], x: Sequence[float]) -> List[float]:
    """Execute y = A x in JAD format (Philippe & Saad p. 36)."""
    n = int(jad["n"])
    perm: Sequence[int] = jad["perm"]
    dj: Sequence[float] = jad["dj"]
    ja: Sequence[int] = jad["ja"]
    ia: Sequence[int] = jad["ia"]
    y_perm = [0.0] * n
    for k in range(len(ia) - 1):
        start, end = ia[k], ia[k + 1]
        for row_pos, ptr in enumerate(range(start, end)):
            y_perm[row_pos] += dj[ptr] * float(x[ja[ptr]])
    y = [0.0] * n
    for row_pos, orig_row in enumerate(perm):
        y[orig_row] = y_perm[row_pos]
    return y


def lanczos_tridiagonalize(
    matvec: Callable[[Sequence[float]], Sequence[float]],
    n: int,
    m: int,
    v0: Optional[Sequence[float]] = None,
) -> Tuple[List[float], List[float]]:
    """
    Philippe & Saad (p. 34) symmetric Lanczos recurrence:
    beta_{j+1} v_{j+1} = A v_j - alpha_j v_j - beta_j v_{j-1}.
    Returns (alphas, betas) where len(betas) == len(alphas) - 1 (off-diagonals).
    """
    if n <= 0 or m <= 0:
        raise ValueError("n and m must be positive")
    steps = min(n, m)
    v = [float(x) for x in v0] if v0 is not None else [1.0 / math.sqrt(n)] * n
    norm0 = math.sqrt(math.fsum(x * x for x in v))
    if norm0 == 0.0:
        raise ValueError("Initial Lanczos vector v0 must be non-zero")
    v = [x / norm0 for x in v]
    v_prev = [0.0] * n
    beta_prev = 0.0
    alphas: List[float] = []
    betas: List[float] = []

    for j in range(steps):
        w = [float(x) for x in matvec(v)]
        alpha = math.fsum(w[i] * v[i] for i in range(n))
        alphas.append(alpha)
        r = [w[i] - alpha * v[i] - beta_prev * v_prev[i] for i in range(n)]
        beta = math.sqrt(math.fsum(x * x for x in r))
        if j + 1 < steps:
            if beta <= 1e-13:
                break
            betas.append(beta)
            v_prev = v
            v = [x / beta for x in r]
            beta_prev = beta
    return alphas, betas


def vmsec_sturm_count(alphas: Sequence[float], betas: Sequence[float], x: float) -> int:
    """
    Philippe & Saad (pp. 37-39) VMSEC divided Sturm sequence:
    sigma_i(x) = alpha_i - x - beta_{i-1}^2 / sigma_{i-1}(x).
    Returns exact count of eigenvalues strictly less than x.
    """
    n = len(alphas)
    if n == 0:
        return 0
    neg_count = 0
    sigma = float(alphas[0]) - float(x)
    if sigma < 0.0:
        neg_count += 1
    for i in range(1, n):
        denom = sigma if abs(sigma) > 1e-30 else (1e-30 if sigma >= 0.0 else -1e-30)
        b = float(betas[i - 1])
        sigma = (float(alphas[i]) - float(x)) - (b * b) / denom
        if sigma < 0.0:
            neg_count += 1
    return neg_count


def vmsec_multisection_eigenvalues(
    alphas: Sequence[float],
    betas: Sequence[float],
    tol: float = 1e-10,
) -> List[float]:
    """
    Philippe & Saad (pp. 38-39) VMSEC Gershgorin bracket + Sturm bisection
    for all eigenvalues of a symmetric tridiagonal matrix.
    """
    n = len(alphas)
    if n == 0:
        return []
    if n == 1:
        return [float(alphas[0])]
    lo = min(
        float(alphas[i])
        - (abs(float(betas[i - 1])) if i > 0 else 0.0)
        - (abs(float(betas[i])) if i + 1 < n else 0.0)
        for i in range(n)
    ) - 1.0
    hi = max(
        float(alphas[i])
        + (abs(float(betas[i - 1])) if i > 0 else 0.0)
        + (abs(float(betas[i])) if i + 1 < n else 0.0)
        for i in range(n)
    ) + 1.0

    eigs: List[float] = []
    for k in range(1, n + 1):
        a, b = lo, hi
        while b - a > tol:
            mid = 0.5 * (a + b)
            if vmsec_sturm_count(alphas, betas, mid) < k:
                a = mid
            else:
                b = mid
        eigs.append(0.5 * (a + b))
    return eigs


# ============================================================================
# 5. CHRETIENNE (Ch. 2.6, pp. 165-176) + TEL (Ch. 3.2, pp. 187-198) +
#    BERMOND-KONIG (Ch. 3.3, pp. 199-210) + AKL-DEHNE (Ch. 2.2, pp. 127-135)
# ============================================================================

def check_condition_H(
    pred_map: Mapping[Hashable, Sequence[Hashable]],
    p: Mapping[Hashable, float],
    nu: Mapping[Tuple[Hashable, Hashable], float],
) -> bool:
    """Chretienne (p. 166) Condition (H): forall i, min_{j in PRED(i)} p_j >= max_{j in PRED(i)} nu_{ji}."""
    for i, preds in pred_map.items():
        if not preds:
            continue
        if min(p[j] for j in preds) < max(nu[(j, i)] for j in preds):
            return False
    return True


def colin_duplication_schedule(
    topo_nodes: Sequence[Hashable],
    pred_map: Mapping[Hashable, Sequence[Hashable]],
    p: Mapping[Hashable, float],
    nu: Mapping[Tuple[Hashable, Hashable], float],
) -> Dict[str, Any]:
    """
    Colin et al. (1988) / Chretienne Sec. 4.1 (pp. 166-168) O(n^2) optimal
    distributed task-duplication scheduler under Condition (H).
    Corrects the Fig. 4 caption erratum (exact makespan 21 on 5 processors).
    """
    if not check_condition_H(pred_map, p, nu):
        raise ValueError("Colin duplication scheduler requires Condition (H)")
    b: Dict[Hashable, float] = {}
    for j in topo_nodes:
        preds = list(pred_map.get(j, ()))
        if not preds:
            b[j] = 0.0
        else:
            best = math.inf
            for k in preds:
                rem = max(
                    (b[i] + p[i] + nu[(i, j)] for i in preds if i != k),
                    default=-math.inf,
                )
                cand = max(b[k] + p[k], rem)
                if cand < best:
                    best = cand
            b[j] = best

    crit_succ: Dict[Hashable, List[Hashable]] = {u: [] for u in topo_nodes}
    crit_indeg: Dict[Hashable, int] = {u: 0 for u in topo_nodes}
    crit_edges: List[Tuple[Hashable, Hashable]] = []
    for j in topo_nodes:
        for i in pred_map.get(j, ()):
            if b[j] < b[i] + p[i] + nu[(i, j)]:
                crit_edges.append((i, j))
                crit_succ[i].append(j)
                crit_indeg[j] += 1

    paths: List[List[Hashable]] = []

    def _dfs(u: Hashable, cur: List[Hashable]) -> None:
        if not crit_succ[u]:
            paths.append(list(cur))
            return
        for v in crit_succ[u]:
            cur.append(v)
            _dfs(v, cur)
            cur.pop()

    for u in topo_nodes:
        if crit_indeg[u] == 0:
            _dfs(u, [u])

    makespan = max((b[u] + p[u] for u in topo_nodes), default=0.0)
    return {
        "start_times": b,
        "makespan": makespan,
        "critical_edges": crit_edges,
        "processor_paths": paths,
        "processors_used": len(paths),
    }


def chretienne_intree_schedule(
    root: Hashable,
    pred_map: Mapping[Hashable, Sequence[Hashable]],
    p: Mapping[Hashable, float],
    nu: Mapping[Tuple[Hashable, Hashable], float],
) -> Dict[str, Any]:
    """
    Chretienne (1988) Sec. 4.2 (pp. 167, 169) O(n^2) optimal no-duplication
    in-tree scheduler under Condition (H).
    """
    if not check_condition_H(pred_map, p, nu):
        raise ValueError("Chretienne in-tree scheduler requires Condition (H)")
    postorder: List[Hashable] = []

    def _post(u: Hashable) -> None:
        for ch in pred_map.get(u, ()):
            _post(ch)
        postorder.append(u)

    _post(root)
    proc_assign: Dict[Hashable, int] = {}
    start_time: Dict[Hashable, float] = {}
    next_proc = 0

    for r in postorder:
        preds = list(pred_map.get(r, ()))
        if not preds:
            proc_assign[r] = next_proc
            next_proc += 1
            start_time[r] = 0.0
        else:
            best_k = preds[0]
            best_t = math.inf
            for k in preds:
                rem = max(
                    (start_time[j] + p[j] + nu[(j, r)] for j in preds if j != k),
                    default=-math.inf,
                )
                cand = max(start_time[k] + p[k], rem)
                if cand < best_t:
                    best_t = cand
                    best_k = k
            proc_assign[r] = proc_assign[best_k]
            start_time[r] = best_t

    makespan = start_time[root] + p[root]
    return {
        "start_times": start_time,
        "processor_map": proc_assign,
        "processors_used": next_proc,
        "makespan": makespan,
    }


def solve_fork_optimal(
    p0: float,
    p: Sequence[float],
    nu: Sequence[float],
) -> Tuple[float, List[int]]:
    """
    Chretienne Sec. 6.1 (pp. 172-175) exact polynomial FORK (and time-reversed
    JOIN) makespan solver via forced-local set K(B) = {j : p0 + nu_j + p_j > B}.
    Uses strongly-polynomial O(n log n) candidate threshold scan (works for both
    int and float weights, avoiding the unrounded midpoint hazard on p. 174).
    """
    n = len(p)
    if n != len(nu):
        raise ValueError("p and nu must match in length")
    if n == 0:
        return (float(p0), [])
    order = sorted(range(n), key=lambda i: nu[i] + p[i], reverse=True)
    best_m = float(p0) + max(nu[i] + p[i] for i in range(n))
    best_local: List[int] = []
    local_sum = 0.0
    local_so_far: List[int] = []
    for idx_pos, task_idx in enumerate(order):
        local_sum += float(p[task_idx])
        local_so_far.append(task_idx)
        rem_max = (
            float(nu[order[idx_pos + 1]]) + float(p[order[idx_pos + 1]])
            if idx_pos + 1 < n
            else 0.0
        )
        cand = float(p0) + max(local_sum, rem_max)
        if cand < best_m:
            best_m = cand
            best_local = sorted(local_so_far)
    return (best_m, best_local)


def solve_two_paths_extended_fork(
    p0: float,
    p_a: Sequence[float],
    nu_a: Sequence[float],
    p_b: Sequence[float],
    nu_b: Sequence[float],
) -> Tuple[float, str, int]:
    """
    Chretienne Sec. 6.2 (pp. 174-176) Lemma 3 exact O(p + q) solver over
    all p + q + 1 dominant A/B-schedules.
    """
    na, nb = len(p_a), len(p_b)
    if na != len(nu_a) or nb != len(nu_b):
        raise ValueError("Chain durations and delays must match in length")
    pref_a = [0.0]
    for v in p_a:
        pref_a.append(pref_a[-1] + float(v))
    pref_b = [0.0]
    for v in p_b:
        pref_b.append(pref_b[-1] + float(v))
    tot_a, tot_b = pref_a[-1], pref_b[-1]

    best: Tuple[float, str, int] = (float(p0) + tot_a + tot_b, "SEQ", -1)
    for i in range(nb):
        m_a = float(p0) + pref_b[i] + max(tot_a, float(nu_b[i]) + (tot_b - pref_b[i]))
        if m_a < best[0]:
            best = (m_a, "A", i)
    for i in range(na):
        m_b = float(p0) + pref_a[i] + max(tot_b, float(nu_a[i]) + (tot_a - pref_a[i]))
        if m_b < best[0]:
            best = (m_b, "B", i)
    return best


# --- Tel (Ch. 3.2, pp. 187-198): Total Algorithms, GOSSIP & Mutex ---

@dataclass(frozen=True)
class TelEvent:
    eid: int
    pid: Hashable
    kind: Literal["send", "recv", "internal", "decide"]
    local_idx: int
    msg_id: Optional[int] = None


def is_total_execution(processes: Set[Hashable], events: Sequence[TelEvent]) -> bool:
    """Tel Def. 1.1 & 1.2 (p. 188): >=1 decide event and e_q -> d_p for all q, p."""
    adj: Dict[int, Set[int]] = {e.eid: {e.eid} for e in events}
    by_proc: Dict[Hashable, List[TelEvent]] = defaultdict(list)
    sends: Dict[int, int] = {}
    for e in events:
        by_proc[e.pid].append(e)
        if e.kind == "send" and e.msg_id is not None:
            sends[e.msg_id] = e.eid
    for plist in by_proc.values():
        plist.sort(key=lambda x: x.local_idx)
        for u, v in zip(plist, plist[1:]):
            adj[u.eid].add(v.eid)
    for e in events:
        if e.kind == "recv" and e.msg_id in sends:
            adj[sends[e.msg_id]].add(e.eid)

    closure: Dict[int, Set[int]] = {}
    for e in events:
        seen = {e.eid}
        q = deque([e.eid])
        while q:
            cur = q.popleft()
            for nxt in adj[cur]:
                if nxt not in seen:
                    seen.add(nxt)
                    q.append(nxt)
        closure[e.eid] = seen

    enroll: Dict[Hashable, int] = {}
    decides: List[int] = []
    for e in sorted(events, key=lambda x: x.local_idx):
        enroll.setdefault(e.pid, e.eid)
        if e.kind == "decide":
            decides.append(e.eid)
    if not decides or set(enroll.keys()) != processes:
        return False
    return all(d in closure[enroll[q]] for d in decides for q in processes)


@dataclass
class TelGossipNode:
    """Tel Algorithm E (pp. 192-194): 2NE-bounded unidirectional GOSSIP."""

    pid: Hashable
    in_neighbors: FrozenSet[Hashable]
    out_neighbors: FrozenSet[Hashable]
    ho: Set[Hashable] = field(init=False)
    ok: Set[Hashable] = field(default_factory=set)
    rec: Dict[Hashable, bool] = field(init=False)
    last_sent: Dict[Hashable, Tuple[FrozenSet[Hashable], FrozenSet[Hashable]]] = field(
        default_factory=dict
    )
    decided: bool = False

    def __post_init__(self) -> None:
        self.ho = {self.pid}
        self.rec = {q: False for q in self.in_neighbors}

    def enabled_sends(self) -> List[Tuple[Hashable, FrozenSet[Hashable], FrozenSet[Hashable]]]:
        cur = (frozenset(self.ho), frozenset(self.ok))
        return [(q, cur[0], cur[1]) for q in self.out_neighbors if self.last_sent.get(q) != cur]

    def mark_sent(self, q: Hashable, ho_s: FrozenSet[Hashable], ok_s: FrozenSet[Hashable]) -> None:
        self.last_sent[q] = (ho_s, ok_s)

    def on_receive(self, sender: Hashable, ho_m: Set[Hashable], ok_m: Set[Hashable]) -> None:
        self.rec[sender] = True
        self.ho |= ho_m
        self.ok |= ok_m

    def step_internal(self) -> bool:
        if all(self.rec.values()) and self.pid not in self.ok:
            self.ok.add(self.pid)
        if not self.decided and self.ho == self.ok:
            self.decided = True
        return self.decided


@dataclass
class TelTotalMutexNode:
    """Tel Sec. 4.1 (pp. 195-197) Mutual Exclusion superimposition + Sec. 5 Resynch."""

    pid: Any
    seq_nr: int = 0
    request: bool = False
    req_id: Optional[Tuple[int, Any]] = None
    in_cs: bool = False
    mes_q: deque = field(default_factory=deque)

    def request_cs(self) -> Tuple[int, Any]:
        if self.request or self.in_cs:
            raise ValueError("Process already has active CS request")
        self.seq_nr += 1
        self.req_id = (self.seq_nr, self.pid)
        self.request = True
        return self.req_id

    def should_defer(self, tag: Tuple[int, Any]) -> bool:
        return self.request and self.req_id is not None and self.req_id < tag

    def on_message_arrive(
        self,
        tag: Tuple[int, Any],
        payload: Any,
        exec_recv: Callable[[Tuple[int, Any], Any], None],
    ) -> bool:
        self.seq_nr = max(self.seq_nr, int(tag[0]))
        if self.should_defer(tag):
            self.mes_q.append((tag, payload))
            return False
        exec_recv(tag, payload)
        return True

    def on_decide(self, tag: Tuple[int, Any]) -> bool:
        if tag[1] == self.pid:
            self.in_cs = True
            return True
        return False

    def leave_cs(self, exec_recv: Callable[[Tuple[int, Any], Any], None]) -> None:
        self.in_cs = False
        self.request = False
        self.req_id = None
        while self.mes_q:
            tag, payload = self.mes_q.popleft()
            exec_recv(tag, payload)

    def on_resynch_normal(self) -> Optional[Tuple[int, Any]]:
        """Tel Sec. 5 recovery: interrupted CS holder gets seq_nr=0 (-> next 1), others 1 (-> next 2)."""
        was_active = self.in_cs or self.request
        self.seq_nr = 0 if self.in_cs else 1
        self.in_cs = False
        self.request = False
        self.req_id = None
        self.mes_q.clear()
        return self.request_cs() if was_active else None


# --- Bermond & Konig (Ch. 3.3, pp. 199-210): de Bruijn/Kautz & D* ---

def generalized_de_bruijn(d: int, n: int) -> Dict[int, List[int]]:
    """Bermond & Konig Sec. 3.3 (p. 205): arc i -> (d*i + a) mod n for 0 <= a < d."""
    return {i: [(d * i + a) % n for a in range(d)] for i in range(n)}


def generalized_kautz(d: int, n: int) -> Dict[int, List[int]]:
    """Bermond & Konig Sec. 3.3 (p. 205): arc i -> (-d*i - a) mod n for 1 <= a <= d."""
    return {i: [(-d * i - a) % n for a in range(1, d + 1)] for i in range(n)}


def polynomial_matrix_sum(
    adj: Mapping[int, Sequence[int]],
    values: Mapping[int, float],
    coeffs: Mapping[int, float],
) -> Dict[int, float]:
    """
    Bermond & Konig Sec. 4 (p. 207) zero-memorization sum protocol for digraphs
    satisfying sum_{p=1..D} a_p A^p = J (de Bruijn: {D: 1.0}; Kautz: {D-1: 1.0, D: 1.0}).
    """
    nodes = list(adj.keys())
    in_nbrs: Dict[int, List[int]] = {u: [] for u in nodes}
    for u, outs in adj.items():
        for v in outs:
            in_nbrs[v].append(u)
    D = max(coeffs.keys(), default=0)
    S = {u: float(values[u]) for u in nodes}
    R = {u: 0.0 for u in nodes}
    for p in range(1, D + 1):
        S = {u: math.fsum(S[pred] for pred in in_nbrs[u]) for u in nodes}
        a_p = float(coeffs.get(p, 0.0))
        if a_p:
            for u in nodes:
                R[u] += a_p * S[u]
    return R


def orient_largest_to_smallest(
    edges: Sequence[Tuple[int, int]],
) -> Tuple[Dict[int, List[int]], Dict[int, List[int]]]:
    """Bermond & Konig Sec. 5 (p. 208): orient every undirected edge hi -> lo."""
    out_adj: Dict[int, List[int]] = {}
    in_adj: Dict[int, List[int]] = {}
    for u, v in edges:
        out_adj.setdefault(u, [])
        out_adj.setdefault(v, [])
        in_adj.setdefault(u, [])
        in_adj.setdefault(v, [])
        hi, lo = (u, v) if u > v else (v, u)
        out_adj[hi].append(lo)
        in_adj[lo].append(hi)
    return out_adj, in_adj


def min_orientation_reversals(
    out_adj: Mapping[int, Sequence[int]],
    in_adj: Mapping[int, Sequence[int]],
    src: int,
) -> Dict[int, int]:
    """0-1 BFS computing k(src, v): minimum orientation reversals from src to all v."""
    inf_val = 10**9
    dist = {(u, d): inf_val for u in out_adj for d in (1, -1)}
    dq: deque[Tuple[int, int]] = deque()
    for d in (1, -1):
        dist[(src, d)] = 0
        dq.append((src, d))
    while dq:
        u, d = dq.popleft()
        cur = dist[(u, d)]
        for nxt_dir, nbrs in ((1, out_adj[u]), (-1, in_adj[u])):
            cost = 0 if nxt_dir == d else 1
            for v in nbrs:
                if cur + cost < dist[(v, nxt_dir)]:
                    dist[(v, nxt_dir)] = cur + cost
                    if cost == 0:
                        dq.appendleft((v, nxt_dir))
                    else:
                        dq.append((v, nxt_dir))
    return {u: min(dist[(u, 1)], dist[(u, -1)]) for u in out_adj}


# --- Akl & Dehne (Ch. 2.2, pp. 127-135): M/D/1 Pipelined Search Stability ---

def md1_rho_for_max_queue(L: float) -> float:
    """
    Akl & Dehne Eq. (10) rationalized cancellation-free form:
    rho(L) = L + 1 - sqrt(L^2 + 1) = 2L / (L + 1 + hypot(L, 1)).
    """
    if L < 0.0:
        raise ValueError("L must be >= 0")
    if math.isinf(L):
        return 1.0
    return (2.0 * L) / (L + 1.0 + math.hypot(L, 1.0))


def md1_utilization(n: int, N: int, T: float, xi: float) -> float:
    """Akl & Dehne Eq. (6): rho = xi * log2(n / N) / (N * T)."""
    if N <= 0 or n <= 0 or T <= 0.0 or xi <= 0.0:
        raise ValueError("n, N, T, xi must be strictly positive")
    if n <= N:
        return 0.0
    return (xi * math.log2(n / N)) / (N * T)


def md1_expected_queue_length(rho: float) -> float:
    """Akl & Dehne Eq. (8): Pollaczek-Khinchine M/D/1 mean number in system."""
    if rho < 0.0:
        raise ValueError("rho must be >= 0")
    if rho >= 1.0:
        return math.inf
    return (rho * (2.0 - rho)) / (2.0 * (1.0 - rho))


def is_admissible_coarse_search(
    n: int,
    N: int,
    T: float,
    xi: float,
    L: float = math.inf,
    t_hop: float = 0.0,
) -> bool:
    """Akl & Dehne Lemma 1 & Thm. 2 overflow-safe log2-space admissibility gate."""
    if T <= t_hop or N <= 0 or n <= 0 or xi <= 0.0:
        return False
    if n <= N:
        return True
    log2_per_proc = math.log2(n) - math.log2(N)
    rho_cap = 1.0 if math.isinf(L) else md1_rho_for_max_queue(L)
    bound = rho_cap * (T / xi) * N
    return (log2_per_proc < bound) if math.isinf(L) else (log2_per_proc <= bound)


# ============================================================================
# 6. IRIGOIN-TRIOLET (Ch. 4.5, pp. 297-308) + FEAUTRIER (Ch. 4.6, pp. 309-320)
#    + EISENBEIS-JALBY (Ch. 4.8, pp. 329-341) + PAZAT (Ch. 4.7, pp. 321-328)
# ============================================================================

@dataclass(frozen=True)
class GeneratingSystem:
    """Irigoin & Triolet Eq. (4) Minkowski-Weyl generating system (V, R, L)."""

    vertices: Tuple[Tuple[int, ...], ...] = ()
    rays: Tuple[Tuple[int, ...], ...] = ()
    lines: Tuple[Tuple[int, ...], ...] = ()


def _int_dot(u: Sequence[int], v: Sequence[int]) -> int:
    return sum(int(a) * int(b) for a, b in zip(u, v))


def check_linear_schedule_polyhedral(
    gs: GeneratingSystem,
    sigma: Sequence[int],
) -> Tuple[bool, str]:
    """
    Irigoin & Triolet Theorem 2 (Eqs. 6-7, p. 305):
    Verifies whether linear schedule vector sigma lies in Sigma(D_tilde).
    """
    has_zero = any(all(c == 0 for c in v) for v in gs.vertices)
    if has_zero and gs.lines:
        return (False, "CASE3_EMPTY_SIGMA_ZERO_VERTEX_WITH_LINES")
    if not has_zero:
        ok = (
            all(_int_dot(sigma, v) >= 1 for v in gs.vertices)
            and all(_int_dot(sigma, r) >= 0 for r in gs.rays)
            and all(_int_dot(sigma, ln) == 0 for ln in gs.lines)
        )
        return (ok, "CASE1_EQ6" if ok else "CASE1_EQ6_VIOLATED")
    ok = (
        all(_int_dot(sigma, v) >= 1 for v in gs.vertices if any(c != 0 for c in v))
        and all(_int_dot(sigma, r) >= 1 for r in gs.rays)
    )
    return (ok, "CASE2_EQ7" if ok else "CASE2_EQ7_VIOLATED")


def check_supernode_partitioning(
    gs: GeneratingSystem,
    normals: Sequence[Sequence[int]],
) -> Dict[str, Any]:
    """
    Irigoin & Triolet Theorem 3 (Eqs. 8-9, p. 306):
    Verifies hyperplane normals H_mat = [h_1, ..., h_N] lie in the dual cone H
    (h.v >= 0, h.r >= 0, h.l == 0) AND have full rank N (bounded supernodes).
    """
    n_dim = len(normals)
    dual_ok = all(
        all(_int_dot(h, v) >= 0 for v in gs.vertices)
        and all(_int_dot(h, r) >= 0 for r in gs.rays)
        and all(_int_dot(h, ln) == 0 for ln in gs.lines)
        for h in normals
    )
    # Exact Gaussian elimination over Fraction for full-rank determinant check
    mat = [[Fraction(int(x)) for x in row] for row in normals]
    rank = 0
    if n_dim > 0 and all(len(r) == n_dim for r in mat):
        r_idx = 0
        for col in range(n_dim):
            piv = next((r for r in range(r_idx, n_dim) if mat[r][col] != 0), None)
            if piv is None:
                continue
            mat[r_idx], mat[piv] = mat[piv], mat[r_idx]
            pv = mat[r_idx][col]
            for r in range(r_idx + 1, n_dim):
                if mat[r][col] != 0:
                    factor = mat[r][col] / pv
                    for c in range(col, n_dim):
                        mat[r][c] -= factor * mat[r_idx][c]
            r_idx += 1
        rank = r_idx
    full_rank = n_dim > 0 and rank == n_dim
    return {
        "dual_cone_valid": dual_ok,
        "full_rank": full_rank,
        "rank": rank,
        "dimension": n_dim,
        "valid_supernode_tiling": dual_ok and full_rank,
    }


def check_ddv_linear_schedule(ddv: Sequence[str], sigma: Sequence[int]) -> bool:
    """Wolfe / Irigoin-Triolet Sec. 3.2 & 3.4 DDV-restricted schedule check."""
    # For each '<' ray e_i >= 0 -> sigma_i >= 0, plus at least one positive carrying component
    for sym, s_i in zip(ddv, sigma):
        if sym in ("<", "<=") and s_i < 0:
            return False
        if sym in (">", ">=") and s_i > 0:
            return False
    return any(
        (sym == "<" and s_i >= 1) or (sym == ">" and s_i <= -1)
        for sym, s_i in zip(ddv, sigma)
    )


# --- Feautrier (Ch. 4.6, pp. 309-320): SCoP, Quast, PIP Gomory Cut ---

def c_remainder(a: int, b: int) -> int:
    """Feautrier Sec. 1.1 (p. 309): C-semantics truncation-toward-zero remainder."""
    if b == 0:
        raise ZeroDivisionError("division by zero")
    return a - int(a / b) * b


def check_adjacent_loop_interchange(
    dep_pairs: Sequence[Tuple[Sequence[int], Sequence[int]]],
    level_0based: int,
) -> bool:
    """
    Feautrier Sec. 3.1.2 Eqs. (8)-(10) (pp. 312-313):
    Adjacent loops (level, level+1) are legally interchangeable iff no dependence
    pair (a, b) satisfies a[:level] == b[:level] and a[level] < b[level] and b[level+1] < a[level+1].
    """
    for a, b in dep_pairs:
        if (
            tuple(a[:level_0based]) == tuple(b[:level_0based])
            and a[level_0based] < b[level_0based]
            and b[level_0based + 1] < a[level_0based + 1]
        ):
            return False
    return True


@dataclass(frozen=True)
class QuastEmpty:
    pass


@dataclass(frozen=True)
class QuastLeaf:
    inst: str
    coord: Tuple[int, ...]


@dataclass(frozen=True)
class QuastCond:
    predicate: str
    true_branch: "Quast"
    false_branch: "Quast"


Quast = QuastEmpty | QuastLeaf | QuastCond


def quast_simplify(q: Quast) -> Quast:
    """Feautrier Sec. 4.1 (p. 314) sibling collapse: if(x) y else y => y."""
    if isinstance(q, QuastCond):
        t_br = quast_simplify(q.true_branch)
        f_br = quast_simplify(q.false_branch)
        if t_br == f_br:
            return t_br
        return QuastCond(q.predicate, t_br, f_br)
    return q


def quast_lexmax(q1: Quast, q2: Quast) -> Quast:
    """Feautrier Sec. 4.1 (p. 314) 3-rule terminating lexmax rewrite system."""
    if isinstance(q1, QuastEmpty):
        return quast_simplify(q2)
    if isinstance(q2, QuastEmpty):
        return quast_simplify(q1)
    if isinstance(q1, QuastCond):
        return quast_simplify(
            QuastCond(
                q1.predicate,
                quast_lexmax(q1.true_branch, q2),
                quast_lexmax(q1.false_branch, q2),
            )
        )
    if isinstance(q2, QuastCond):
        return quast_simplify(
            QuastCond(
                q2.predicate,
                quast_lexmax(q1, q2.true_branch),
                quast_lexmax(q1, q2.false_branch),
            )
        )
    # Two leaves: compare coordinates lexicographically
    if q1.coord < q2.coord:
        return q2
    if q2.coord < q1.coord:
        return q1
    return q2 if q1.inst <= q2.inst else q1


def pip_gomory_cut_step(
    s_row_num: Sequence[int],
    t_row_num: Sequence[int],
    D: int,
) -> Dict[str, Any]:
    """
    Feautrier Appendix A.1 Algorithm N Step (3) (p. 318):
    Given a fractional rational tableau row (s_row_num / D, t_row_num / D) with
    common denominator D > 0, returns the exact parametric Gomory cut row
    (S_{m+1}, t_{m+1} + q) and the two context constraints bounding the new
    integer quotient parameter q:
        0 <= ((-D * t_i(z)) mod D) - q * D <= D - 1.
    """
    if D <= 0:
        raise ValueError("Common denominator D must be > 0")
    s_cut_num = [int(c) % D for c in s_row_num]
    r_z = [(-int(c)) % D for c in t_row_num]
    is_integral = all(x == 0 for x in s_cut_num) and all(x == 0 for x in r_z)
    return {
        "D": D,
        "already_integral": is_integral,
        "s_cut_num": s_cut_num,
        "r_z_coeffs": r_z,
        "t_cut_num_without_q": [-x for x in r_z],
        "q_coeff_in_t_cut_num": D,
        "context_lower_ge_0": {"r_z": r_z, "q_coeff": -D, "const_shift": 0},
        "context_upper_ge_0": {"r_z": [-x for x in r_z], "q_coeff": D, "const_shift": D - 1},
    }


# --- Eisenbeis & Jalby (Ch. 4.8, pp. 329-341): Bivaluated Loop Scheduling ---

@dataclass(frozen=True)
class BivaluatedEdge:
    src: Hashable
    dst: Hashable
    v: int
    h: int


def _has_positive_cycle(
    nodes: Sequence[Hashable],
    edges: Sequence[Tuple[Hashable, Hashable, Fraction]],
) -> bool:
    """Bellman-Ford positive-cycle detector over exact Fractions."""
    dist: Dict[Hashable, Fraction] = {u: Fraction(0) for u in nodes}
    n = len(nodes)
    for step in range(n):
        updated = False
        for u, w, weight in edges:
            cand = dist[u] + weight
            if cand > dist[w]:
                dist[w] = cand
                updated = True
                if step == n - 1:
                    return True
        if not updated:
            break
    return False


def max_cycle_cost_ratio(
    nodes: Sequence[Hashable],
    edges: Sequence[BivaluatedEdge],
) -> Optional[Fraction]:
    """
    Eisenbeis & Jalby Prop 4.1 (p. 334):
    Exact rational L_0 = max_C v(C) / h(C) over all cycles C in bivaluated
    multigraph G. Returns None if G has a zero-height positive-value cycle
    (infeasible), Fraction(0) if acyclic, else exact Fraction(p, q).
    """
    if not nodes or not edges:
        return Fraction(0)
    # 1. Check zero-height cycles (h == 0, v > 0)
    h0_edges = [(e.src, e.dst, Fraction(e.v)) for e in edges if e.h == 0 and e.v > 0]
    if h0_edges and _has_positive_cycle(nodes, h0_edges):
        return None
    # 2. Check if graph is acyclic (no cycle at all -> L_0 = 0)
    unit_edges = [(e.src, e.dst, Fraction(1)) for e in edges]
    if not _has_positive_cycle(nodes, unit_edges):
        return Fraction(0)

    # 3. Exact Lawler / Dinkelbach parametric iteration over Fractions:
    # Start from safe upper bound and tighten via exact Bellman-Ford / Karp cycle witness
    max_v = max(abs(e.v) for e in edges)
    h_sum = max(1, sum(e.h for e in edges))
    lo = Fraction(0)
    hi = Fraction(max_v * len(nodes), 1)
    # Binary search until interval width < 1 / (h_sum * (h_sum + 1)) -> unique rational
    eps = Fraction(1, h_sum * (h_sum + 1) + 1)
    while hi - lo >= eps:
        mid = (lo + hi) / 2
        shifted = [(e.src, e.dst, Fraction(e.v) - mid * Fraction(e.h)) for e in edges]
        if _has_positive_cycle(nodes, shifted):
            lo = mid
        else:
            hi = mid
    # Snap exact rational p/q with denominator <= h_sum inside [lo, hi]
    best = hi.limit_denominator(h_sum)
    # Verify exactness: best must have no positive cycle, and any slightly smaller fails
    shifted_best = [(e.src, e.dst, Fraction(e.v) - best * Fraction(e.h)) for e in edges]
    if _has_positive_cycle(nodes, shifted_best):
        # Scan Farey candidates with denom <= h_sum in (lo, hi]
        cands: List[Fraction] = []
        for q in range(1, h_sum + 1):
            p_min = math.floor(lo * q)
            p_max = math.ceil(hi * q)
            for p_num in range(max(0, p_min), p_max + 1):
                f = Fraction(p_num, q)
                if lo <= f <= hi:
                    cands.append(f)
        for cand in sorted(set(cands)):
            sh = [(e.src, e.dst, Fraction(e.v) - cand * Fraction(e.h)) for e in edges]
            if not _has_positive_cycle(nodes, sh):
                best = cand
                break
    return best


def unroll_bivaluated_graph(
    nodes: Sequence[Hashable],
    edges: Sequence[BivaluatedEdge],
    k: int,
    non_constant_distances: bool = False,
) -> Tuple[List[Tuple[Hashable, int]], List[BivaluatedEdge]]:
    """
    Eisenbeis & Jalby Sec. 4.2 Lemma 4.2 & Prop 4.3 (pp. 335-336):
    Unroll bivaluated multigraph by factor k >= 1. When non_constant_distances=True,
    constructs intermediate graph G' adding (u, u, v=0, h=1) on cyclic nodes first.
    """
    if k < 1:
        raise ValueError("Unroll factor k must be >= 1")
    work_edges = list(edges)
    if non_constant_distances:
        # Add (u, u, v=0, h=1) to every node participating in any cycle
        reach: Dict[Hashable, Set[Hashable]] = {}
        adj: Dict[Hashable, List[Hashable]] = {u: [] for u in nodes}
        for e in edges:
            adj[e.src].append(e.dst)
        for start in nodes:
            seen: Set[Hashable] = set()
            q = deque(adj[start])
            while q:
                cur = q.popleft()
                if cur not in seen:
                    seen.add(cur)
                    q.extend(adj[cur])
            reach[start] = seen
        for u in nodes:
            if u in reach[u]:
                work_edges.append(BivaluatedEdge(u, u, v=0, h=1))

    unrolled_nodes = [(u, j) for u in nodes for j in range(k)]
    unrolled_edges: List[BivaluatedEdge] = []
    for e in work_edges:
        for j in range(k):
            dst_j = (j + e.h) % k
            new_h = (j + e.h) // k
            unrolled_edges.append(BivaluatedEdge((e.src, j), (e.dst, dst_j), e.v, new_h))
    return unrolled_nodes, unrolled_edges


def build_L_constrained_graph(
    nodes: Sequence[Hashable],
    edges: Sequence[BivaluatedEdge],
    L: Fraction,
) -> Tuple[List[BivaluatedEdge], List[Tuple[Hashable, Hashable]]]:
    """
    Eisenbeis & Jalby Def. 4.2, Lemma 4.3, Lemma 4.4, Lemma 5.2 (pp. 336-337):
    For L >= L_0, computes all-pairs longest shifted paths w_L(e) = v - L*h via
    Floyd-Warshall over exact Fractions, adding height-0 edge (u, w, v=1, h=0)
    whenever dist[u][w] > 0 (strict ordering omega(u) < omega(w)).
    """
    idx_of = {u: i for i, u in enumerate(nodes)}
    n = len(nodes)
    neg_inf: Optional[Fraction] = None
    dist: List[List[Optional[Fraction]]] = [[neg_inf] * n for _ in range(n)]
    for i in range(n):
        dist[i][i] = Fraction(0)
    for e in edges:
        ui, wi = idx_of[e.src], idx_of[e.dst]
        w_val = Fraction(e.v) - L * Fraction(e.h)
        cur = dist[ui][wi]
        if cur is None or w_val > cur:
            dist[ui][wi] = w_val

    for k in range(n):
        for i in range(n):
            dik = dist[i][k]
            if dik is None:
                continue
            for j in range(n):
                dkj = dist[k][j]
                if dkj is None:
                    continue
                cand = dik + dkj
                cur = dist[i][j]
                if cur is None or cand > cur:
                    dist[i][j] = cand

    for i in range(n):
        if dist[i][i] is not None and dist[i][i] > 0:
            raise ValueError(f"L={L} is below minimum cycle cost ratio L_0")

    extra_pairs: List[Tuple[Hashable, Hashable]] = []
    out_edges = list(edges)
    for i in range(n):
        for j in range(n):
            if i != j and dist[i][j] is not None and dist[i][j] > 0:
                extra_pairs.append((nodes[i], nodes[j]))
                out_edges.append(BivaluatedEdge(nodes[i], nodes[j], v=1, h=0))
    return out_edges, extra_pairs


def solve_cyclic_schedule_problem1(
    nodes: Sequence[Hashable],
    edges: Sequence[BivaluatedEdge],
    L: int,
) -> Dict[Hashable, int]:
    """
    Eisenbeis & Jalby Problem 1 (p. 334):
    Find integer start offsets omega: V -> Z>=0 satisfying
    omega(T_1) + v <= omega(T_2) + h * L for every bivaluated edge.
    """
    shifted = [(e.src, e.dst, Fraction(e.v - e.h * L)) for e in edges]
    dist: Dict[Hashable, int] = {u: 0 for u in nodes}
    n = len(nodes)
    for step in range(n):
        updated = False
        for u, w, wt in shifted:
            cand = dist[u] + int(wt)
            if cand > dist[w]:
                dist[w] = cand
                updated = True
                if step == n - 1:
                    raise ValueError(f"Infeasible cyclic schedule at integer latency L={L}")
        if not updated:
            break
    min_off = min(dist.values(), default=0)
    return {u: v - min_off for u, v in dist.items()}


# --- Pazat (Ch. 4.7, pp. 321-328): Friendly-Greedy Process Assignment ---

def friendly_greedy_assign(
    C: Sequence[Sequence[float]],
    D: Sequence[Sequence[int]],
    seed_proc: int,
    seed_node: int,
    tie_mode: Literal["max", "min"] = "max",
) -> Dict[str, Any]:
    """
    Pazat Sec. 4.1 (pp. 324-327) O(n^3) diameter-staged Friendly-Greedy mapping.
    Uses D[p][place[j]] <= step (French 'inferieur a'), Q(i) friend-weight
    maximization, cct(i) tie-breaking ('max'=FGP, 'min'=FGM), and corrected
    direct-link efficiency = direct_edges / total_edges.
    """
    n = len(C)
    if n == 0 or len(D) != n:
        raise ValueError("C and D must be matching non-empty n x n matrices")
    diameter = max(max(row) for row in D)
    cct = [sum(float(x) for x in C[i]) for i in range(n)]
    place: Dict[int, int] = {seed_proc: seed_node}
    used_nodes: Set[int] = {seed_node}
    unassigned: Set[int] = set(range(n)) - {seed_proc}
    max_step_used = 1

    for step in range(1, max(1, diameter) + 1):
        while unassigned:
            best_choice: Optional[Tuple[float, float, float, int, int]] = None
            for i in unassigned:
                friends = [j for j in place if C[i][j] > 0]
                q_i = sum(float(C[i][j]) for j in friends)
                best_p: Optional[int] = None
                best_cost = math.inf
                for p_node in range(n):
                    if p_node in used_nodes:
                        continue
                    if all(D[p_node][place[j]] <= step for j in friends):
                        cost = sum(float(C[i][j]) * D[p_node][place[j]] for j in friends)
                        if cost < best_cost:
                            best_cost = cost
                            best_p = p_node
                if best_p is None:
                    continue
                tie_key = cct[i] if tie_mode == "max" else -cct[i]
                cand = (q_i, tie_key, -best_cost, -i, best_p)
                if best_choice is None or cand > best_choice:
                    best_choice = cand
            if best_choice is None:
                break
            chosen_i = -int(best_choice[3])
            chosen_p = int(best_choice[4])
            place[chosen_i] = chosen_p
            used_nodes.add(chosen_p)
            unassigned.remove(chosen_i)
            max_step_used = step
        if not unassigned:
            break

    total_edges = 0
    direct_edges = 0
    total_weighted_cost = 0.0
    for i in range(n):
        for j in range(i + 1, n):
            if C[i][j] > 0:
                total_edges += 1
                hop = D[place[i]][place[j]]
                total_weighted_cost += float(C[i][j]) * hop
                if hop == 1:
                    direct_edges += 1
    direct_eff = (direct_edges / total_edges) if total_edges > 0 else 1.0
    return {
        "placement": place,
        "max_step_used": max_step_used,
        "optimal_direct_embedding": max_step_used == 1 and direct_edges == total_edges,
        "direct_link_efficiency": round(direct_eff, 6),
        "total_weighted_cost": total_weighted_cost,
    }


# ============================================================================
# 7. UNIFIED ZOE + ABL∀TION BRIDGE ENTRYPOINTS
# ============================================================================

def evaluate_cosnard_distributed_audit(
    *,
    cut_vectors: Sequence[Sequence[int]],
    peer_echo_count: int = 3,
    n_peers: int = 3,
    fault_budget_t: int = 1,
    clock_delta: float = 1.0,
    clock_rho: float = 0.01,
    clock_eps: float = 0.5,
) -> Dict[str, Any]:
    """
    Run unified Cosnard (1989) distributed audit for Zoe Fuzzy-Trace / Inverse Spine:
      - Mattern Ch. 3.6 vector-time cut consistency + global time sup(X) + non-FIFO snapshot check
      - Neiger & Toueg Ch. 3.7 T_cg quorum gate (n > 2t) & Delta' = eps + (1 + rho)*Delta bound
      - Jouvelot & Gifford FX-88 Ch. 4.2 stage-isolation, cobegin shared-write ban, & effect masking
    """
    consistent = is_consistent_cut(cut_vectors)
    t_global = list(cut_global_time(cut_vectors)) if cut_vectors else []

    cg_admissible = n_peers > 2 * fault_budget_t and fault_budget_t >= 0
    cg_quorum_met = cg_admissible and (peer_echo_count >= n_peers - fault_budget_t)
    delta_prime = effective_sync_delay(clock_delta, clock_rho, clock_eps)

    # FX-88 static audit for Zoe's 4 stages + parallel EQ-15 Gist/Verbatim drawers
    r_immut = FXRegion.immutable()
    r_logprobs = FXRegion.concrete("@qwen4_logprobs")
    r_sources = FXRegion.concrete("@citation_sources")
    r_belief = FXRegion.concrete("@belief_state")
    r_drawer = FXRegion.concrete("@drawer_output")
    r_chan = FXRegion.concrete("@referee_chan")
    r_gist_tmp = FXRegion.abstract("r_gist_scratch")
    r_verb_tmp = FXRegion.abstract("r_verb_scratch")

    gist_raw = maxeff(
        [
            AtomicEffect("read", r_immut),
            AtomicEffect("read", r_logprobs),
            AtomicEffect("read", r_sources),
            AtomicEffect("alloc", r_gist_tmp),
            AtomicEffect("write", r_gist_tmp),
            AtomicEffect("out", r_chan),
        ]
    )
    verb_raw = maxeff(
        [
            AtomicEffect("read", r_logprobs),
            AtomicEffect("read", r_sources),
            AtomicEffect("alloc", r_verb_tmp),
            AtomicEffect("write", r_verb_tmp),
            AtomicEffect("in", r_chan),
        ]
    )
    gist_masked = mask_effects(gist_raw, return_type_regions=[r_drawer], free_var_regions=[r_logprobs, r_sources, r_chan])
    verb_masked = mask_effects(verb_raw, return_type_regions=[r_drawer], free_var_regions=[r_logprobs, r_sources, r_chan])
    # Masking removes local scratch writes completely -> cobegin non-interfering!
    cobegin_safe = not effects_interfere(gist_masked, verb_masked, mode="cobegin")
    belief_unmutated = all(
        not (e.kind == "write" and regions_alias(e.region, r_belief))
        for e in (gist_masked | verb_masked)
    )

    return {
        "contract": CONTRACT_COSNARD_V1,
        "mattern_ch3_6": {
            "consistent_cut_valid": consistent,
            "global_time_sup": t_global,
            "non_fifo_snapshot_protocol": "white_red_mod2_deficiency",
        },
        "neiger_toueg_ch3_7": {
            "n_peers": n_peers,
            "fault_budget_t": fault_budget_t,
            "t_cg_bound_n_gt_2t": cg_admissible,
            "t_cg_quorum_met": cg_quorum_met,
            "effective_sync_delay_delta_prime": round(delta_prime, 6),
            "discrete_delay_ceil": discrete_sync_delay_bound(clock_delta, clock_rho, clock_eps),
        },
        "fx88_ch4_2": {
            "immutable_region_discarded": True,
            "gist_scratch_masked": not any(e.region == r_gist_tmp for e in gist_masked),
            "verbatim_scratch_masked": not any(e.region == r_verb_tmp for e in verb_masked),
            "cobegin_parallel_drawers_safe": cobegin_safe,
            "belief_state_unmutated_by_observation": belief_unmutated,
        },
        "constitutional": dict(CONSTITUTIONAL_INVARIANTS_COSNARD),
    }


def analyze_cfg_cosnard_v1(
    nodes: Sequence[str],
    edges: Sequence[Tuple[str, str]],
    entry: str,
    exit_node: str,
) -> Dict[str, Any]:
    """
    Zero-token Cosnard (1989) structural analysis for ABL∀TION zoe-partition CFGs:
      - Delosme Ch. 1.6 Generalized Bareiss reachability & shortest-path closure
      - Eisenbeis & Jalby Ch. 4.8 bivaluated cyclic latency L_0 & optimal unroll k
      - Chretienne Ch. 2.6 FORK communication-delay makespan on entry fan-out
    """
    uniq_nodes = list(dict.fromkeys(nodes))
    n = len(uniq_nodes)
    if n == 0 or entry not in uniq_nodes or exit_node not in uniq_nodes:
        return {"available": False, "contract": CONTRACT_COSNARD_V1}

    idx = {u: i for i, u in enumerate(uniq_nodes)}
    # Cap dense Delosme Bareiss matrix at n <= 24 for ultra-fast O(n^3) local checks
    entry_to_exit_hops: Optional[int] = None
    delosme_used = False
    if n <= 24:
        alg = ShortestPathAlgebra()
        A = [[math.inf] * n for _ in range(n)]
        for u, v in edges:
            if u in idx and v in idx:
                A[idx[u]][idx[v]] = 1.0
        B = [[0.0 if i == idx[exit_node] else math.inf] for i in range(n)]
        sol = delosme_bareiss_solve(alg, A, B)
        dist_val = sol[idx[entry]][0]
        entry_to_exit_hops = None if math.isinf(dist_val) else int(round(dist_val))
        delosme_used = True

    # Classify back-edges (idx[v] <= idx[u]) as loop-carried height h=1, forward edges h=0
    biv_edges = [
        BivaluatedEdge(u, v, v=1, h=(1 if idx[v] <= idx[u] else 0))
        for u, v in edges
        if u in idx and v in idx
    ]
    l0 = max_cycle_cost_ratio(uniq_nodes, biv_edges)
    l0_float = None if l0 is None else float(l0)
    unroll_k = None if l0 is None else (1 if l0 == 0 else int(l0.denominator))

    # Chretienne FORK makespan over entry out-neighbors
    entry_succs = [v for u, v in edges if u == entry and v in idx and v != entry]
    fork_makespan, fork_local = solve_fork_optimal(
        p0=1.0,
        p=[1.0] * len(entry_succs),
        nu=[1.0] * len(entry_succs),
    )

    return {
        "available": True,
        "contract": CONTRACT_COSNARD_V1,
        "delosme_bareiss_used": delosme_used,
        "entry_to_exit_shortest_hops": entry_to_exit_hops,
        "eisenbeis_jalby_L0": None if l0 is None else str(l0),
        "eisenbeis_jalby_L0_float": l0_float,
        "optimal_unroll_k": unroll_k,
        "chretienne_entry_fork_makespan": fork_makespan,
        "chretienne_entry_fork_local_count": len(fork_local),
    }


__all__ = [
    "AtomicEffect",
    "BivaluatedEdge",
    "CONSTITUTIONAL_INVARIANTS_COSNARD",
    "CONTRACT_COSNARD_V1",
    "CriticalPathAlgebra",
    "DELOSME_DM_PROJ",
    "DELOSME_TAU_OPT",
    "EffectTypeError",
    "FXRegion",
    "FX_EFFECT_KINDS",
    "GeneratingSystem",
    "IMMUTABLE_REGION",
    "MATTERN_DEFAULT_TICK",
    "MATTERN_RED",
    "MATTERN_WHITE",
    "M_BOT",
    "MatternNonFifoSnapshotCoordinator",
    "MatternSnapshotProcess",
    "NonSkippingLogicalClock",
    "PHASE_MULT_CG",
    "PHASE_MULT_FULL_3T",
    "PHASE_MULT_FULL_4T",
    "PHASE_MULT_GA_2PHASE",
    "PHASE_MULT_GA_3PHASE",
    "PathAlgebra",
    "Quast",
    "QuastCond",
    "QuastEmpty",
    "QuastLeaf",
    "ReachabilityAlgebra",
    "ReliableBroadcastInstance",
    "ShortestPathAlgebra",
    "TelEvent",
    "TelGossipNode",
    "TelTotalMutexNode",
    "analyze_cfg_cosnard_v1",
    "build_L_constrained_graph",
    "c_remainder",
    "check_adjacent_loop_interchange",
    "check_cg_bound",
    "check_clock_drift",
    "check_condition_H",
    "check_ddv_linear_schedule",
    "check_fx_optimizations",
    "check_ga_bound",
    "check_linear_schedule_polyhedral",
    "check_logical_comm_delivery",
    "check_supernode_partitioning",
    "chretienne_intree_schedule",
    "colin_duplication_schedule",
    "cut_global_time",
    "cut_lattice_sup_inf",
    "delosme_bareiss_reduce",
    "delosme_bareiss_solve",
    "discrete_sync_delay_bound",
    "effective_sync_delay",
    "effects_interfere",
    "evaluate_cosnard_distributed_audit",
    "friendly_greedy_assign",
    "generalized_de_bruijn",
    "generalized_kautz",
    "is_admissible_coarse_search",
    "is_consistent_cut",
    "is_total_execution",
    "jad_compress",
    "jad_spmv",
    "lanczos_tridiagonalize",
    "make_permutation",
    "mask_effects",
    "max_cycle_cost_ratio",
    "maxeff",
    "md1_expected_queue_length",
    "md1_rho_for_max_queue",
    "md1_utilization",
    "min_orientation_reversals",
    "orient_largest_to_smallest",
    "permute_vector",
    "pip_gomory_cut_step",
    "polynomial_matrix_sum",
    "quast_lexmax",
    "quast_simplify",
    "reconcile_version_vectors",
    "regions_alias",
    "satisfies_message_restriction",
    "solve_cyclic_schedule_problem1",
    "solve_fork_optimal",
    "solve_two_paths_extended_fork",
    "t_cg_phase2_step",
    "unroll_bivaluated_graph",
    "validate_vrb_round",
    "vc_concurrent",
    "vc_happens_before_o1",
    "vc_inf",
    "vc_le",
    "vc_lt",
    "vc_receive",
    "vc_sup",
    "vc_tick",
    "vc_zero",
    "verify_delosme_schedule",
    "vmsec_multisection_eigenvalues",
    "vmsec_sturm_count",
]
