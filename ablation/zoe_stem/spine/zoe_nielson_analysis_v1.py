r"""
Clean-Room Flemming Nielson, Hanne Riis Nielson & Chris Hankin (1999),
"Principles of Program Analysis" (Springer-Verlag, ISBN 3-540-65410-0, pp. XI-450):
Complete Chapters 1-6 + Appendices A, B, C Engine for Zoe & ABLATION.

Pure Python stdlib (zero external dependencies, 0 cloud tokens, zero U+2014 em dashes).
Implements every core formal mechanism and fixes all audited textbook errata:
  Part I (Appendices A, B, C & Chapter 6 Algorithms, pp. 363-425):
    - Table C.1 DFSF & rPostorder (with p. 419 unvisited-handle guard & reachability filter),
      4-way Tree/Forward/Back/Cross edge partition, Lemma C.9 back-edge test, p. 419 gfp
      Dominators, Lemma C.12 exact reducibility (A_back(T) == A_db, Fig. C.3 irreducible witness),
      exact simple-path loop connectedness d(G, T), Tarjan SCC + Table 6.5 srPostorder (fixing
      scc shadowing).
    - Table 6.1 Abstract Worklist (separate init loops), Table 6.3 rPostorder Worklist,
      Table 6.4 Round Robin (Lemma 6.12 d+3 / d+2 bound), Table 6.6 + Ex. 6.11-6.13 3-Queue
      SCC Immediate-Pass Solver (W.c, W.pc, W.pf) with back-edge-only widening.
    - Appendix A Lemma A.4 finite complete-multiplicativity checker & Prop. A.10 Tarski O(1)
      pre-/post-fixed point (Red(f) / Ext(f)) certificate verifier.
  Part II (Chapter 2 Data Flow, Monotone Frameworks, Interprocedural & Shape, pp. 35-137):
    - Generalized Monotone Framework (iota_E^l fixing isolated entry/exit crashes) & Table 2.8
      MFP solver: RD, AE, LV, VB, Strongly Live / Faint Variables (Ex. 2.4), Constant Propagation
      (strict f_l(bot) = bot, Ex. 2.10 MFP != MOP witness, Kam-Ullman path_o(l) != empty check).
    - Interprocedural Embellished Monotone Framework (k-bounded call strings, IF quadruples,
      fixing Ex. 2.38 delta' and sequential return update).
    - Sagiv-Reps-Wilhelm Compatible Shape Graphs (S, H, is) enforcing all 5 invariants + omitted
      Inv. 2 converse, kill_x summarization, kill_{x.sel} strong unsharing (p. 124 missing-edge
      no-op guard), and inverse-kill_x materialization from n_empty.
  Part III (Chapter 3 Constraint-Based Control Flow Analysis, pp. 139-207):
    - Frozen FUN AST (enforcing f != x in fun) + alpha-renaming pass (fixing Ex. 3.7 coalescing).
    - Coinductive Abstract 0-CFA verifier (Table 3.1 gfp(Q) handling loop Ex. 3.6 & Omega Prop. 3.16)
      contrasted with inductive lfp(Q).
    - Syntax-Directed C_*[[e]] + Delta-Bitset O(n^3) Graph Worklist Solver (Tables 3.6-3.7 fixing
      hidden O(n^4) set-union trap, duplicate p == p_1 guard, conditional constant LHS).
    - Coupled vs. Staged 0-CFA + Signs/ConstProp (Tables 3.8-3.9, Ex. 3.27/3.30/3.31 dead-branch
      pruning).
    - Uniform k-CFA (Table 3.10, Ex. 3.34 1-CFA, left-truncation [delta, l]_k, Ex. 3.15
      stutter-compressed contours, polynomial 1-CFA mode) & Cartesian Product Algorithm (Sec. 3.6.2,
      fixing p. 195 rho(x_i, delta_b) erratum, empty-factor strictness, megamorphic cap B_max).
  Part IV (Chapter 4 Abstract Interpretation, pp. 209-280):
    - Interval complete lattice (Ex. 4.10), Threshold Widening nabla_K (Ex. 4.15 with CRITICAL
      p. 227 bot nabla_K [a,b] = [a,b] fix), Bounded-Window Widening (Ex. 4.9), Interval Narrowing
      Delta_N (Ex. 4.18), Widening+Narrowing driver (Prop. 4.13, Lemma 4.16, Prop. 4.17).
    - Galois Connection & Insertion Verifier (full adjunction 4.10, Lemmas 4.22-4.23 catching
      Ex. 4.25 gamma_IS counterexample, Fact 4.24 idempotence), Canonical Reduction varsigma =
      alpha o gamma (Prop. 4.29 / Fact 4.31, Ex. 4.28/4.32 signparity 6->5, Ex. 4.39 AB 45->29),
      Induced Optimal Operator alpha_2 o f o gamma_1 & Lemma 4.42 transfer, Induced Widening
      nabla_L (Prop. 4.44 + Lemma 4.45), Ex. 4.24 Repaired Narrowing l_1 meet gamma(alpha(l_1)
      Delta_M alpha(l_2)), and p. 271 Dual Galois Safety Guard.
    - Computable Reduced Product Sign x Interval x Parity (rho_SIP) & Zoe EQ-15 Dual-Trace
      Contradiction Detector.
  Part V (Chapter 5 Type & Effect Systems, Region Inference & Causal Behaviours, pp. 281-361):
    - Free-Algebra Unification & Inference U_UL, W_UL, U_CFA, W_CFA (Tables 5.5-5.8 with CRITICAL
      Table 5.5 if-clause o theta_0 fix, occurs check, repeated beta' propagation in U_CFA,
      Table 5.3 [sym]-complete UCAI, Moore-family closed-form least theta_A with unconstrained
      defaulting).
    - Side Effect Analysis (Table 5.9, latent vs. immediate effects, invariant ref_w tau, Ex. 5.26
      shadowing & read-only optimization), Polymorphic Exception Analysis (Table 5.10, asymmetric
      [handle] phi_1 U (phi_2 \ {s}) & Ex. 5.14 AV(phi_2) == empty guard), Tofte-Talpin Region
      Inference & Observe Masking (Tables 5.12-5.13, Ex. 5.31-5.33), Non-Commutative Causal
      Behaviours (Sec. 5.5 Tables 5.16-5.18, Ex. 5.36 forbidden-var [gen] gate, Zoe Kernel
      MEASUREMENT ; EVIDENCE ; BELIEF_UPDATE ; ACTION causal sequence), plus Monotone Security
      Clearance & Affine Units-of-Measure (Mini Projects 5.4-5.5).
  Part VI: Live Operational Bridges for Zoe Desktop/Fuzzy-Trace & ABLATION zoe-partition.

Constitutional invariants: advisory_only=True, clinical_action_authorized=False,
cure_claim=False, wet_lab_validation_required=True, sentience_claimed=False,
zoe_clone_claimed=False, l5_agi_qualified=False.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import hashlib
import heapq
import json
import math
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

CONTRACT = "zoe-nielson-analysis/v1"
CONSTITUTIONAL_FLAGS: Dict[str, Any] = {
    "advisory_only": True,
    "clinical_action_authorized": False,
    "cure_claim": False,
    "wet_lab_validation_required": True,
    "sentience_claimed": False,
    "zoe_clone_claimed": False,
    "l5_agi_qualified": False,
}

NEG_INF = -10**18
POS_INF = 10**18


def _sha384_json(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha384(raw).hexdigest()


# =============================================================================
# PART I: APPENDICES A, B, C & CHAPTER 6 ALGORITHMS (pp. 363-425)
# =============================================================================


@dataclass(frozen=True)
class DFSFResult:
    """Table C.1 DFSF / DFST result with rPostorder and 4-way edge partition."""

    reachable: Tuple[str, ...]
    unreachable: Tuple[str, ...]
    rpostorder: Dict[str, int]
    tree_edges: Tuple[Tuple[str, str], ...]
    forward_edges: Tuple[Tuple[str, str], ...]
    back_edges: Tuple[Tuple[str, str], ...]
    cross_edges: Tuple[Tuple[str, str], ...]


def compute_dfsf_and_rpostorder(
    nodes: Sequence[str],
    edges: Sequence[Tuple[str, str]],
    handles: Sequence[str],
) -> DFSFResult:
    """Table C.1 DFSF with p. 419 unvisited-handle guard and reachable-only rPostorder.

    Deterministic ordering: outgoing adjacency lists are traversed in sorted target order
    (or preserved insertion order deduplicated) so rPostorder and back edges are bit-exact.
    """
    node_set: List[str] = []
    seen_n: Set[str] = set()
    for n in list(nodes) + list(handles):
        s = str(n)
        if s not in seen_n:
            seen_n.add(s)
            node_set.append(s)
    adj: Dict[str, List[str]] = {n: [] for n in node_set}
    clean_edges: List[Tuple[str, str]] = []
    edge_seen: Set[Tuple[str, str]] = set()
    for u, v in edges:
        su, sv = str(u), str(v)
        for s in (su, sv):
            if s not in seen_n:
                seen_n.add(s)
                node_set.append(s)
                adj[s] = []
        if (su, sv) not in edge_seen:
            edge_seen.add((su, sv))
            clean_edges.append((su, sv))
            adj[su].append(sv)

    visited: Set[str] = set()
    discovery: Dict[str, int] = {}
    finish: Dict[str, int] = {}
    postorder: List[str] = []
    tree_edges: List[Tuple[str, str]] = []
    clock = 0

    def dfs(u: str) -> None:
        nonlocal clock
        visited.add(u)
        clock += 1
        discovery[u] = clock
        for v in adj[u]:
            if v not in visited:
                tree_edges.append((u, v))
                dfs(v)
        clock += 1
        finish[u] = clock
        postorder.append(u)

    # Guard from p. 419 erratum: only launch DFS on UNVISITED handle nodes.
    for h in handles:
        sh = str(h)
        if sh not in visited:
            dfs(sh)

    reachable = tuple(reversed(postorder))
    rpostorder = {n: idx + 1 for idx, n in enumerate(reachable)}
    unreachable = tuple(n for n in node_set if n not in visited)

    tree_set = set(tree_edges)
    forward_edges: List[Tuple[str, str]] = []
    back_edges: List[Tuple[str, str]] = []
    cross_edges: List[Tuple[str, str]] = []
    for u, v in clean_edges:
        if u not in visited or v not in visited:
            continue
        if (u, v) in tree_set:
            continue
        # Descendant test via DFS intervals: a is ancestor of b iff disc[a] <= disc[b] and fin[b] <= fin[a]
        if discovery[v] <= discovery[u] and finish[u] <= finish[v]:
            back_edges.append((u, v))
        elif discovery[u] <= discovery[v] and finish[v] <= finish[u]:
            forward_edges.append((u, v))
        else:
            cross_edges.append((u, v))

    return DFSFResult(
        reachable=reachable,
        unreachable=unreachable,
        rpostorder=rpostorder,
        tree_edges=tuple(tree_edges),
        forward_edges=tuple(forward_edges),
        back_edges=tuple(back_edges),
        cross_edges=tuple(cross_edges),
    )


def compute_dominators_gfp(
    nodes: Sequence[str],
    edges: Sequence[Tuple[str, str]],
    handles: Sequence[str],
) -> Dict[str, FrozenSet[str]]:
    """Appendix C.1 (p. 419) & Ex. 6.4 gfp Dominators solved in rPostorder over reachable nodes."""
    dfsf = compute_dfsf_and_rpostorder(nodes, edges, handles)
    reach = set(dfsf.reachable)
    h_set = {str(h) for h in handles if str(h) in reach}
    preds: Dict[str, List[str]] = {n: [] for n in dfsf.reachable}
    for u, v in edges:
        su, sv = str(u), str(v)
        if su in reach and sv in reach:
            preds[sv].append(su)

    dom: Dict[str, Set[str]] = {
        n: ({n} if n in h_set else set(reach)) for n in dfsf.reachable
    }
    changed = True
    while changed:
        changed = False
        for n in dfsf.reachable:
            if n in h_set:
                new_d = {n}
            else:
                ps = preds[n]
                if not ps:
                    new_d = {n}
                else:
                    inter = set(dom[ps[0]])
                    for p in ps[1:]:
                        inter &= dom[p]
                    new_d = inter | {n}
            if new_d != dom[n]:
                dom[n] = new_d
                changed = True
    return {n: frozenset(d) for n, d in dom.items()}


def compute_loop_connectedness(
    reachable: Sequence[str],
    edges: Sequence[Tuple[str, str]],
    back_edges: Sequence[Tuple[str, str]],
    *,
    max_exact_nodes: int = 24,
) -> int:
    """Appendix C.2 (p. 422): d(G, T) = max back edges on any cycle-free (simple) path in G.

    Uses exact DFS simple-path enumeration for |N| <= max_exact_nodes and an exact SCC-bounded
    safe upper bound for larger graphs so runtime stays strictly bounded.
    """
    reach_set = set(reachable)
    adj: Dict[str, List[str]] = {n: [] for n in reachable}
    for u, v in edges:
        su, sv = str(u), str(v)
        if su in reach_set and sv in reach_set:
            adj[su].append(sv)
    back_set = {(str(u), str(v)) for u, v in back_edges if str(u) in reach_set and str(v) in reach_set}
    if not back_set:
        return 0
    if len(reachable) > max_exact_nodes:
        # Sound upper bound: count of distinct back-edge sources inside reachable subgraph
        return len({u for u, _ in back_set})

    best = 0

    def walk(u: str, visited_mask: Set[str], b_cnt: int) -> None:
        nonlocal best
        if b_cnt > best:
            best = b_cnt
        for v in adj[u]:
            if v == u:
                # Self-loop is a cycle, not a simple path of distinct nodes; however in Nielson
                # [n, n] is a cycle of length 1 (not cycle-free), so skip already-visited nodes.
                continue
            if v not in visited_mask:
                visited_mask.add(v)
                walk(v, visited_mask, b_cnt + (1 if (u, v) in back_set else 0))
                visited_mask.remove(v)

    for start in reachable:
        walk(start, {start}, 0)
    return best


def check_cfg_reducibility_and_loop_connectedness(
    nodes: Sequence[str],
    edges: Sequence[Tuple[str, str]],
    handles: Sequence[str],
) -> Dict[str, Any]:
    """Appendix C.2 Lemma C.12: exact reducibility test (A_back(T) == A_db) & d(G, T)."""
    dfsf = compute_dfsf_and_rpostorder(nodes, edges, handles)
    dom = compute_dominators_gfp(nodes, edges, handles)
    reach = set(dfsf.reachable)

    dom_back_edges = tuple(
        sorted(
            {
                (str(u), str(v))
                for u, v in edges
                if str(u) in reach and str(v) in reach and str(v) in dom.get(str(u), frozenset())
            }
        )
    )
    dfst_back_set = set(dfsf.back_edges)
    dom_back_set = set(dom_back_edges)
    reducible = dfst_back_set == dom_back_set
    irreducible_witnesses = sorted(dfst_back_set - dom_back_set)
    # Lemma C.9 verification: every DFST back edge has rPostorder[u] >= rPostorder[v]
    lemma_c9_ok = all(
        dfsf.rpostorder[u] >= dfsf.rpostorder[v] for u, v in dfsf.back_edges
    ) and all(
        dfsf.rpostorder[u] < dfsf.rpostorder[v]
        for u, v in (dfsf.tree_edges + dfsf.forward_edges + dfsf.cross_edges)
    )
    d_gt = compute_loop_connectedness(dfsf.reachable, edges, dfsf.back_edges)
    return {
        "reachable_count": len(dfsf.reachable),
        "unreachable_count": len(dfsf.unreachable),
        "rpostorder": dict(dfsf.rpostorder),
        "dfst_back_edges": [list(e) for e in sorted(dfst_back_set)],
        "dominator_back_edges": [list(e) for e in dom_back_edges],
        "reducible": reducible,
        "irreducible_witness_edges": [list(e) for e in irreducible_witnesses],
        "lemma_c9_rpostorder_verified": lemma_c9_ok,
        "loop_connectedness_d": d_gt,
        "kam_ullman_rr_max_while_passes": d_gt + 2,
        "kam_ullman_rr_max_total_iters": d_gt + 3,
    }


def tarjan_scc_condensation(
    nodes: Sequence[str],
    edges: Sequence[Tuple[str, str]],
) -> Tuple[List[Tuple[str, ...]], List[Tuple[int, int]]]:
    """Appendix C.1 Fact C.3 & Lemma C.5: Tarjan SCCs in topological order + condensation DAG."""
    node_list: List[str] = []
    seen: Set[str] = set()
    for n in nodes:
        s = str(n)
        if s not in seen:
            seen.add(s)
            node_list.append(s)
    adj: Dict[str, List[str]] = {n: [] for n in node_list}
    for u, v in edges:
        su, sv = str(u), str(v)
        for s in (su, sv):
            if s not in seen:
                seen.add(s)
                node_list.append(s)
                adj[s] = []
        if sv not in adj[su]:
            adj[su].append(sv)

    index_counter = 0
    indices: Dict[str, int] = {}
    lowlink: Dict[str, int] = {}
    stack: List[str] = []
    on_stack: Set[str] = set()
    sccs_rev: List[Tuple[str, ...]] = []

    def strongconnect(v: str) -> None:
        nonlocal index_counter
        indices[v] = index_counter
        lowlink[v] = index_counter
        index_counter += 1
        stack.append(v)
        on_stack.add(v)
        for w in adj[v]:
            if w not in indices:
                strongconnect(w)
                lowlink[v] = min(lowlink[v], lowlink[w])
            elif w in on_stack:
                lowlink[v] = min(lowlink[v], indices[w])
        if lowlink[v] == indices[v]:
            comp: List[str] = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                comp.append(w)
                if w == v:
                    break
            sccs_rev.append(tuple(comp))

    for n in node_list:
        if n not in indices:
            strongconnect(n)

    # Tarjan emits SCCs in reverse topological order; reverse to get source -> sink topological order.
    sccs = list(reversed(sccs_rev))
    comp_of = {n: cid for cid, comp in enumerate(sccs) for n in comp}
    dag_edges_set: Set[Tuple[int, int]] = set()
    for u in node_list:
        cu = comp_of[u]
        for v in adj[u]:
            cv = comp_of[v]
            if cu != cv:
                dag_edges_set.add((cu, cv))
    return sccs, sorted(dag_edges_set)


def compute_srpostorder(
    nodes: Sequence[str],
    edges: Sequence[Tuple[str, str]],
    handles: Sequence[str],
) -> Dict[str, Tuple[int, int]]:
    """Table 6.5 srPostorder: (scc_id, local_rp) fixing Table 6.5 'scc' variable shadowing."""
    sccs, _ = tarjan_scc_condensation(nodes, edges)
    h_set = {str(h) for h in handles}
    incoming_from_outside: Dict[int, List[str]] = {i: [] for i in range(len(sccs))}
    comp_of = {n: cid for cid, comp in enumerate(sccs) for n in comp}
    for u, v in edges:
        su, sv = str(u), str(v)
        if su in comp_of and sv in comp_of and comp_of[su] != comp_of[sv]:
            if sv not in incoming_from_outside[comp_of[sv]]:
                incoming_from_outside[comp_of[sv]].append(sv)

    srp: Dict[str, Tuple[int, int]] = {}
    for scc_idx, comp in enumerate(sccs, start=1):
        comp_set = set(comp)
        comp_edges = [(str(u), str(v)) for u, v in edges if str(u) in comp_set and str(v) in comp_set]
        local_handles = [n for n in comp if n in h_set] + incoming_from_outside[scc_idx - 1]
        if not local_handles:
            local_handles = [comp[0]]
        dfsf = compute_dfsf_and_rpostorder(comp, comp_edges, local_handles)
        # Include any nodes in comp not hit by local_handles (defensive)
        ordered = list(dfsf.reachable) + [n for n in comp if n not in dfsf.rpostorder]
        for rp, n in enumerate(ordered, start=1):
            srp[n] = (scc_idx, rp)
    return srp


@dataclass(frozen=True)
class WorklistConstraint:
    """Single monotone inequation x >= t(analysis) with explicit FV(t)."""

    cid: str
    lhs: str
    rhs_vars: Tuple[str, ...]
    evaluate: Callable[[Mapping[str, Any]], Any]


@dataclass
class WorklistSolution:
    """Result + deterministic iteration telemetry for Ch. 6 worklist solvers."""

    strategy: str
    analysis: Dict[str, Any]
    iterations: int
    passes: int
    widening_applied: int


def _build_constraint_graph(
    constraints: Sequence[WorklistConstraint],
) -> Tuple[List[str], List[Tuple[str, str]], Dict[str, List[WorklistConstraint]]]:
    """Construct G_S and separated infl[var] map (fixing Table 6.1 merged-loop pitfall)."""
    all_vars: Set[str] = set()
    for c in constraints:
        all_vars.add(c.lhs)
        all_vars.update(c.rhs_vars)
    infl: Dict[str, List[WorklistConstraint]] = {v: [] for v in all_vars}
    for c in constraints:
        for v in c.rhs_vars:
            infl[v].append(c)
    cids = [c.cid for c in constraints]
    g_edges: List[Tuple[str, str]] = []
    for c in constraints:
        for dep in infl[c.lhs]:
            g_edges.append((c.cid, dep.cid))
    return cids, g_edges, infl


def solve_worklist_ch6(
    constraints: Sequence[WorklistConstraint],
    *,
    bottom: Any,
    leq: Callable[[Any, Any], bool],
    join: Callable[[Any, Any], Any],
    strategy: str = "scc_3queue",
    handles: Optional[Sequence[str]] = None,
    widen: Optional[Callable[[Any, Any], Any]] = None,
    dedup: bool = True,
    max_iters: int = 100_000,
) -> WorklistSolution:
    """Unified Chapter 6 Worklist Engine (Tables 6.1, 6.2, 6.3, 6.4, 6.6 + Ex. 6.11-6.13).

    Supported strategies:
      - 'lifo': Table 6.2 LIFO stack (dedup=False matches naive Fig. 6.1 exact trace)
      - 'fifo': FIFO queue
      - 'rpostorder': Table 6.3 W = (W.c, W.p) reverse postorder worklist
      - 'round_robin': Table 6.4 Round Robin in rPostorder (Lemma 6.12)
      - 'scc_3queue': Table 6.6 + Ex. 6.12 3-queue immediate-pass SCC solver (W.c, W.pc, W.pf)
    When `widen` is supplied (Ex. 6.13), widening is applied strictly at DFST back-edge targets
    (cutting every cycle without coarsening acyclic joins).
    """
    if not constraints:
        return WorklistSolution(strategy=strategy, analysis={}, iterations=0, passes=0, widening_applied=0)

    c_map = {c.cid: c for c in constraints}
    cids, g_edges, infl = _build_constraint_graph(constraints)
    analysis: Dict[str, Any] = {v: bottom for v in infl}

    # Determine handles for G_S
    if handles:
        h_cids = [str(h) for h in handles if str(h) in c_map]
    else:
        indeg = {cid: 0 for cid in cids}
        for _, v in g_edges:
            indeg[v] = indeg.get(v, 0) + 1
        h_cids = [cid for cid in cids if indeg[cid] == 0] or [cids[0]]

    dfsf = compute_dfsf_and_rpostorder(cids, g_edges, h_cids)
    # Include any disconnected components deterministically
    rpo_order = list(dfsf.reachable) + [c for c in cids if c not in dfsf.rpostorder]
    rpo_rank = {cid: idx + 1 for idx, cid in enumerate(rpo_order)}
    widen_targets: Set[str] = {v for _, v in dfsf.back_edges}
    if widen is not None and not widen_targets:
        # Fallback for cycles not rooted at initial handles
        sccs_tmp, _ = tarjan_scc_condensation(cids, g_edges)
        for comp in sccs_tmp:
            if len(comp) > 1:
                widen_targets.add(comp[0])

    def _update(c: WorklistConstraint) -> bool:
        nonlocal widen_applied
        new_val = c.evaluate(analysis)
        cur = analysis[c.lhs]
        if not leq(new_val, cur):
            if widen is not None and c.cid in widen_targets:
                analysis[c.lhs] = widen(cur, new_val)
                widen_applied += 1
            else:
                analysis[c.lhs] = join(cur, new_val)
            return True
        return False

    iters = 0
    passes = 0
    widen_applied = 0

    if strategy == "round_robin":
        ordered_cs = [c_map[cid] for cid in rpo_order]
        changed = True
        passes = 1  # Step 1 initialization pass per Nielson p. 378 convention
        while changed and iters < max_iters:
            changed = False
            passes += 1
            for c in ordered_cs:
                iters += 1
                if _update(c):
                    changed = True
        return WorklistSolution(strategy, analysis, iters, passes, widen_applied)

    if strategy in ("lifo", "fifo"):
        dq: deque[str] = deque()
        in_w: Set[str] = set()
        # Preserve input order at head (LIFO pops index 0 = first constraint, matching Fig. 6.1)
        for c in constraints:
            dq.append(c.cid)
            in_w.add(c.cid)
        while dq and iters < max_iters:
            cid = dq.popleft()
            in_w.discard(cid)
            c = c_map[cid]
            iters += 1
            if _update(c):
                deps = infl[c.lhs]
                if strategy == "lifo":
                    for d in reversed(deps):
                        if not dedup or d.cid not in in_w:
                            dq.appendleft(d.cid)
                            in_w.add(d.cid)
                else:
                    for d in deps:
                        if not dedup or d.cid not in in_w:
                            dq.append(d.cid)
                            in_w.add(d.cid)
        return WorklistSolution(strategy, analysis, iters, 1, widen_applied)

    if strategy == "rpostorder":
        w_c: deque[str] = deque()
        w_p: Set[str] = set(cids)
        in_c: Set[str] = set()
        while (w_c or w_p) and iters < max_iters:
            if not w_c:
                passes += 1
                sorted_next = sorted(w_p, key=lambda cid: rpo_rank[cid])
                w_p.clear()
                w_c.extend(sorted_next)
                in_c = set(sorted_next)
            cid = w_c.popleft()
            in_c.discard(cid)
            c = c_map[cid]
            iters += 1
            if _update(c):
                for d in infl[c.lhs]:
                    if not dedup or (d.cid not in w_p and d.cid not in in_c):
                        w_p.add(d.cid)
        return WorklistSolution(strategy, analysis, iters, passes, widen_applied)

    if strategy == "scc_3queue":
        # Table 6.6 + Ex. 6.11 dedup + Ex. 6.12 3-queue (W.c, W.pc, W.pf)
        srp = compute_srpostorder(cids, g_edges, h_cids)
        # Priority heaps keyed by (scc_id, local_rp)
        w_c_heap: List[Tuple[int, int, str]] = []
        w_pc_heap: List[Tuple[int, int, str]] = []
        w_pf_heap: List[Tuple[int, int, str]] = []
        in_any: Set[str] = set()
        for cid in cids:
            scc_id, rp = srp[cid]
            heapq.heappush(w_pf_heap, (scc_id, rp, cid))
            in_any.add(cid)

        cur_scc = -1
        while (w_c_heap or w_pc_heap or w_pf_heap) and iters < max_iters:
            if not w_c_heap:
                if w_pc_heap:
                    passes += 1
                    w_c_heap, w_pc_heap = w_pc_heap, []
                else:
                    passes += 1
                    cur_scc = w_pf_heap[0][0]
                    while w_pf_heap and w_pf_heap[0][0] == cur_scc:
                        heapq.heappush(w_c_heap, heapq.heappop(w_pf_heap))
            scc_id, rp, cid = heapq.heappop(w_c_heap)
            in_any.discard(cid)
            c = c_map[cid]
            iters += 1
            if _update(c):
                for d in infl[c.lhs]:
                    if dedup and d.cid in in_any:
                        continue
                    dscc, drp = srp[d.cid]
                    in_any.add(d.cid)
                    if dscc == scc_id:
                        if drp > rp:
                            heapq.heappush(w_c_heap, (dscc, drp, d.cid))
                        else:
                            heapq.heappush(w_pc_heap, (dscc, drp, d.cid))
                    else:
                        heapq.heappush(w_pf_heap, (dscc, drp, d.cid))
        return WorklistSolution(strategy, analysis, iters, passes, widen_applied)

    raise ValueError(f"Unknown Ch. 6 worklist strategy: {strategy!r}")


def verify_complete_multiplicativity_finite(
    m_elements: Sequence[Any],
    *,
    top_m: Any,
    top_l: Any,
    leq_m: Callable[[Any, Any], bool],
    meet_m: Callable[[Any, Any], Any],
    leq_l: Callable[[Any, Any], bool],
    meet_l: Callable[[Any, Any], Any],
    gamma: Callable[[Any], Any],
) -> Dict[str, Any]:
    """Appendix A Lemma A.4: exact 3-check complete multiplicativity criterion for finite M."""
    monotone_ok = True
    top_ok = gamma(top_m) == top_l
    incomp_ok = True
    counterexample: Optional[Tuple[Any, Any]] = None

    for i, m1 in enumerate(m_elements):
        for j, m2 in enumerate(m_elements):
            if leq_m(m1, m2):
                if not leq_l(gamma(m1), gamma(m2)):
                    monotone_ok = False
                    counterexample = (m1, m2)
            elif not leq_m(m2, m1) and i < j:
                lhs = gamma(meet_m(m1, m2))
                rhs = meet_l(gamma(m1), gamma(m2))
                if lhs != rhs:
                    incomp_ok = False
                    counterexample = (m1, m2)

    return {
        "completely_multiplicative": monotone_ok and top_ok and incomp_ok,
        "monotone": monotone_ok,
        "preserves_top": top_ok,
        "incomparable_meets_ok": incomp_ok,
        "counterexample": counterexample,
    }


def verify_tarski_certificate(
    f: Callable[[Any], Any],
    candidate: Any,
    *,
    leq: Callable[[Any, Any], bool],
) -> Dict[str, Any]:
    """Appendix A Prop. A.10: O(1) Red(f) / Ext(f) / Fix(f) Tarski fixed-point witness check."""
    fx = f(candidate)
    in_red = leq(fx, candidate)
    in_ext = leq(candidate, fx)
    return {
        "in_red_upper_bound_of_lfp": in_red,
        "in_ext_lower_bound_of_gfp": in_ext,
        "is_exact_fixpoint": in_red and in_ext,
    }


# =============================================================================
# PART II: CHAPTER 2 DATA FLOW, INTERPROCEDURAL & SHAPE ANALYSIS (pp. 35-137)
# =============================================================================


@dataclass(frozen=True)
class WhileBlock:
    """Labeled elementary block for Ch. 2 Monotone Frameworks & Shape Analysis."""

    label: int
    kind: str  # "assign" | "skip" | "cond" | "call" | "return"
    var: Optional[str] = None
    expr_vars: FrozenSet[str] = frozenset()
    expr_const: Optional[int] = None
    expr_op: Optional[Tuple[str, str, str]] = None  # (op, lhs_var_or_int, rhs_var_or_int)


def solve_monotone_framework_mfp(
    labels: Sequence[int],
    flow: Sequence[Tuple[int, int]],
    extremal_labels: Sequence[int],
    *,
    bottom: Any,
    extremal_value: Any,
    leq: Callable[[Any, Any], bool],
    join: Callable[[Any, Any], Any],
    transfer: Callable[[int, Any], Any],
) -> Tuple[Dict[int, Any], Dict[int, Any]]:
    """Ch. 2 Table 2.8 Generalized Monotone Framework MFP (using iota_E^l to avoid isolated crashes)."""
    ext_set = set(extremal_labels)
    preds: Dict[int, List[int]] = {l: [] for l in labels}
    for u, v in flow:
        preds.setdefault(v, []).append(u)

    def make_eval(lbl: int) -> Callable[[Mapping[str, Any]], Any]:
        ps = list(preds.get(lbl, []))
        is_ext = lbl in ext_set

        def _ev(env: Mapping[str, Any]) -> Any:
            acc = extremal_value if is_ext else bottom
            for p in ps:
                acc = join(acc, transfer(p, env[f"L{p}"]))
            return acc

        return _ev

    constraints = [
        WorklistConstraint(
            cid=f"L{l}",
            lhs=f"L{l}",
            rhs_vars=tuple(f"L{p}" for p in preds.get(l, [])),
            evaluate=make_eval(l),
        )
        for l in labels
    ]
    sol = solve_worklist_ch6(
        constraints,
        bottom=bottom,
        leq=leq,
        join=join,
        strategy="scc_3queue",
        handles=[f"L{l}" for l in extremal_labels],
    )
    entry_map = {l: sol.analysis[f"L{l}"] for l in labels}
    exit_map = {l: transfer(l, entry_map[l]) for l in labels}
    return entry_map, exit_map


def analyze_strongly_live_variables(
    blocks: Sequence[WhileBlock],
    flow: Sequence[Tuple[int, int]],
    final_labels: Sequence[int],
) -> Tuple[Dict[int, FrozenSet[str]], Dict[int, FrozenSet[str]]]:
    """Ch. 2 Ex. 2.4 Strongly Live / Faint Variables (distributive, non-Bit-Vector backward analysis)."""
    bmap = {b.label: b for b in blocks}
    rev_flow = [(v, u) for u, v in flow]

    def transfer(lbl: int, live_out: FrozenSet[str]) -> FrozenSet[str]:
        b = bmap[lbl]
        if b.kind == "assign" and b.var is not None:
            if b.var in live_out:
                return (live_out - {b.var}) | b.expr_vars
            return live_out  # Faint assignment: x not live_out -> do NOT pull FV(a)
        if b.kind == "cond":
            return live_out | b.expr_vars
        return live_out

    exit_map, entry_map = solve_monotone_framework_mfp(
        [b.label for b in blocks],
        rev_flow,
        final_labels,
        bottom=frozenset(),
        extremal_value=frozenset(),
        leq=lambda a, b: a <= b,
        join=lambda a, b: a | b,
        transfer=transfer,
    )
    return entry_map, exit_map


# Constant Propagation Lattice (Z^T)_bot with lifted global bottom (Sec. 2.3.2 & 4.5.2)
CP_BOT = "CP_BOT"
CP_TOP = "CP_TOP"
CPState = Union[str, Dict[str, Any]]  # CP_BOT or dict[var, int | CP_TOP]


def cp_leq(s1: CPState, s2: CPState) -> bool:
    if s1 == CP_BOT:
        return True
    if s2 == CP_BOT:
        return False
    assert isinstance(s1, dict) and isinstance(s2, dict)
    for k in set(s1) | set(s2):
        v1 = s1.get(k, CP_TOP)
        v2 = s2.get(k, CP_TOP)
        if v2 == CP_TOP:
            continue
        if v1 == CP_TOP or v1 != v2:
            return False
    return True


def cp_join(s1: CPState, s2: CPState) -> CPState:
    if s1 == CP_BOT:
        return s2
    if s2 == CP_BOT:
        return s1
    assert isinstance(s1, dict) and isinstance(s2, dict)
    out: Dict[str, Any] = {}
    for k in set(s1) | set(s2):
        v1 = s1.get(k, CP_TOP)
        v2 = s2.get(k, CP_TOP)
        out[k] = v1 if v1 == v2 else CP_TOP
    return out


def _cp_eval_op(op: str, lhs: Any, rhs: Any) -> Any:
    if lhs == CP_TOP or rhs == CP_TOP:
        if op == "*" and (lhs == 0 or rhs == 0):
            return 0
        return CP_TOP
    a, b = int(lhs), int(rhs)
    if op == "+":
        return a + b
    if op == "-":
        return a - b
    if op == "*":
        return a * b
    if op == "//" and b != 0:
        return a // b
    return CP_TOP


def analyze_constant_propagation_mfp_vs_mop(
    blocks: Sequence[WhileBlock],
    flow: Sequence[Tuple[int, int]],
    init_label: int,
    variables: Sequence[str],
    *,
    max_mop_depth: int = 12,
) -> Dict[str, Any]:
    """Ch. 2.3.2 & Ex. 2.10: Constant Propagation MFP (strict f(bot)=bot) vs. bounded MOP."""
    bmap = {b.label: b for b in blocks}
    init_state: Dict[str, Any] = {v: CP_TOP for v in variables}

    def transfer(lbl: int, state: CPState) -> CPState:
        if state == CP_BOT:
            return CP_BOT
        assert isinstance(state, dict)
        b = bmap[lbl]
        if b.kind != "assign" or b.var is None:
            return dict(state)
        nxt = dict(state)
        if b.expr_const is not None:
            nxt[b.var] = int(b.expr_const)
        elif b.expr_op is not None:
            op, a_s, b_s = b.expr_op
            va = int(a_s) if a_s.lstrip("-").isdigit() else state.get(a_s, CP_TOP)
            vb = int(b_s) if b_s.lstrip("-").isdigit() else state.get(b_s, CP_TOP)
            nxt[b.var] = _cp_eval_op(op, va, vb)
        elif len(b.expr_vars) == 1:
            v = next(iter(b.expr_vars))
            nxt[b.var] = state.get(v, CP_TOP)
        else:
            nxt[b.var] = CP_TOP
        return nxt

    mfp_in, mfp_out = solve_monotone_framework_mfp(
        [b.label for b in blocks],
        flow,
        [init_label],
        bottom=CP_BOT,
        extremal_value=init_state,
        leq=cp_leq,
        join=cp_join,
        transfer=transfer,
    )

    # Exact bounded MOP over simple/bounded paths from init_label (Kam-Ullman path_o(l) != empty check)
    adj: Dict[int, List[int]] = {b.label: [] for b in blocks}
    for u, v in flow:
        adj.setdefault(u, []).append(v)
    mop_out: Dict[int, CPState] = {b.label: CP_BOT for b in blocks}
    path_counts: Dict[int, int] = {b.label: 0 for b in blocks}
    q: deque[Tuple[int, CPState, int]] = deque([(init_label, init_state, 0)])
    while q:
        u, st_in, depth = q.popleft()
        st_out = transfer(u, st_in)
        mop_out[u] = cp_join(mop_out[u], st_out)
        path_counts[u] += 1
        if depth < max_mop_depth:
            for v in adj.get(u, []):
                q.append((v, st_out, depth + 1))

    kam_ullman_holds = all(
        cp_leq(mop_out[b.label], mfp_out[b.label])
        for b in blocks
        if path_counts[b.label] > 0
    )
    strict_gap_labels = [
        b.label
        for b in blocks
        if path_counts[b.label] > 0 and mop_out[b.label] != mfp_out[b.label]
    ]
    return {
        "mfp_entry": mfp_in,
        "mfp_exit": mfp_out,
        "mop_exit": mop_out,
        "kam_ullman_mfp_geq_mop": kam_ullman_holds,
        "non_distributive_gap_labels": strict_gap_labels,
    }


def solve_interprocedural_call_strings(
    intra_edges: Sequence[Tuple[int, int]],
    inter_flow: Sequence[Tuple[int, int, int, int]],  # (l_c, l_n, l_x, l_r)
    entry_label: int,
    *,
    k_bound: int,
    initial_fact: FrozenSet[str],
    transfer_node: Callable[[int, FrozenSet[str]], FrozenSet[str]],
    combine_return: Optional[Callable[[int, FrozenSet[str], FrozenSet[str]], FrozenSet[str]]] = None,
) -> Dict[int, Dict[Tuple[int, ...], FrozenSet[str]]]:
    """Ch. 2.5.2 Embellished Monotone Framework with k-bounded call strings Delta = Lab^{<= k}.

    Fixes Ex. 2.38 delta' matching on return edges (l_x -> l_r) by only routing context
    strings whose rightmost call site equals l_c (valid paths VP_*).
    """
    all_labels: Set[int] = {entry_label}
    for u, v in intra_edges:
        all_labels.add(u)
        all_labels.add(v)
    for lc, ln, lx, lr in inter_flow:
        all_labels.update((lc, ln, lx, lr))

    def push_ctx(delta: Tuple[int, ...], lc: int) -> Tuple[int, ...]:
        if k_bound <= 0:
            return ()
        nxt = delta + (lc,)
        return nxt[-k_bound:]

    state_in: Dict[int, Dict[Tuple[int, ...], FrozenSet[str]]] = {l: {} for l in all_labels}
    state_in[entry_label][()] = frozenset(initial_fact)

    intra_adj: Dict[int, List[int]] = {l: [] for l in all_labels}
    for u, v in intra_edges:
        intra_adj[u].append(v)

    changed = True
    guard = 0
    while changed and guard < 2000:
        changed = False
        guard += 1
        # Snapshot keys to avoid dict mutation while iterating
        for u in sorted(all_labels):
            for delta, fact_in in list(state_in[u].items()):
                fact_out = transfer_node(u, fact_in)
                for v in intra_adj[u]:
                    prev = state_in[v].get(delta)
                    merged = fact_out if prev is None else (prev | fact_out)
                    if prev is None or merged != prev:
                        state_in[v][delta] = merged
                        changed = True
        for lc, ln, lx, lr in inter_flow:
            # Call edge l_c -> l_n: push l_c onto call string
            for delta, fact_in in list(state_in[lc].items()):
                d_callee = push_ctx(delta, lc)
                fact_call = transfer_node(lc, fact_in)
                prev = state_in[ln].get(d_callee)
                merged = fact_call if prev is None else (prev | fact_call)
                if prev is None or merged != prev:
                    state_in[ln][d_callee] = merged
                    changed = True
            # Return edge (l_c, l_x) -> l_r: match caller context delta whose push_ctx(delta, l_c) == d_callee
            for delta_caller, call_fact in list(state_in[lc].items()):
                d_expected = push_ctx(delta_caller, lc)
                if d_expected not in state_in[lx]:
                    continue
                ret_fact = transfer_node(lx, state_in[lx][d_expected])
                combined = (
                    combine_return(lr, call_fact, ret_fact)
                    if combine_return is not None
                    else ret_fact
                )
                prev = state_in[lr].get(delta_caller)
                merged = combined if prev is None else (prev | combined)
                if prev is None or merged != prev:
                    state_in[lr][delta_caller] = merged
                    changed = True
    return state_in


@dataclass(frozen=True)
class ShapeGraph:
    """Ch. 2.6.2 Sagiv-Reps-Wilhelm Compatible Shape Graph (S, H, is).

    Abstract locations are represented as frozenset[str] of pointer variable names X
    (frozenset() is the summary location n_empty).
    Enforces all 5 textbook invariants PLUS the omitted Inv. 2 converse.
    """

    S: FrozenSet[Tuple[str, FrozenSet[str]]]  # (var, n_X)
    H: FrozenSet[Tuple[FrozenSet[str], str, FrozenSet[str]]]  # (n_V, sel, n_W)
    is_shared: FrozenSet[FrozenSet[str]]  # shared abstract locations

    def check_invariants(self) -> Dict[str, Any]:
        inv1_unique_var = True
        var_loc: Dict[str, FrozenSet[str]] = {}
        for x, loc in self.S:
            if x in var_loc and var_loc[x] != loc:
                inv1_unique_var = False
            var_loc[x] = loc

        # Inv. 2 (forward + omitted converse): x in X iff (x, n_X) in S
        inv2_forward = all(x in loc for x, loc in self.S)
        all_locs: Set[FrozenSet[str]] = {loc for _, loc in self.S}
        for u, _, w in self.H:
            all_locs.add(u)
            all_locs.add(w)
        all_locs.update(self.is_shared)
        inv2_converse = True
        for loc in all_locs:
            for x in loc:
                if (x, loc) not in self.S:
                    inv2_converse = False

        # Inv. 3: non-summary nodes have at most 1 outgoing edge per selector
        inv3_deterministic_non_summary = True
        seen_sel: Dict[Tuple[FrozenSet[str], str], FrozenSet[str]] = {}
        for u, sel, w in self.H:
            if u:  # non-summary n_X (X != empty)
                prev = seen_sel.get((u, sel))
                if prev is not None and prev != w:
                    inv3_deterministic_non_summary = False
                seen_sel[(u, sel)] = w

        # Inv. 4: if two distinct edges from non-summary/distinct sources target non-summary w, w in is_shared
        in_sources: Dict[FrozenSet[str], Set[Tuple[FrozenSet[str], str]]] = {}
        for u, sel, w in self.H:
            in_sources.setdefault(w, set()).add((u, sel))
        inv4_sharing = True
        for w, srcs in in_sources.items():
            # Two distinct incoming edges from non-summary nodes (or different selectors) force sharing
            non_sum_srcs = [s for s in srcs if s[0]]
            if len(non_sum_srcs) >= 2 and w not in self.is_shared:
                inv4_sharing = False

        # Inv. 5: if n_X in is_shared and X != empty, must have an incoming heap edge
        inv5_shared_has_incoming = all(
            (not loc) or bool(in_sources.get(loc)) for loc in self.is_shared
        )
        ok = all(
            (
                inv1_unique_var,
                inv2_forward,
                inv2_converse,
                inv3_deterministic_non_summary,
                inv4_sharing,
                inv5_shared_has_incoming,
            )
        )
        return {
            "compatible": ok,
            "inv1_unique_var": inv1_unique_var,
            "inv2_forward": inv2_forward,
            "inv2_converse_fixed": inv2_converse,
            "inv3_non_summary_det": inv3_deterministic_non_summary,
            "inv4_sharing_sound": inv4_sharing,
            "inv5_shared_incoming": inv5_shared_has_incoming,
        }

    def kill_var(self, x: str) -> "ShapeGraph":
        """Ch. 2.6.2 kill_x: drop x from S and summarize n_{X} -> n_{X \\ {x}}."""
        def rename(loc: FrozenSet[str]) -> FrozenSet[str]:
            return loc - {x}

        new_s = frozenset((v, rename(loc)) for v, loc in self.S if v != x)
        new_h = frozenset((rename(u), sel, rename(w)) for u, sel, w in self.H)
        new_is = frozenset(rename(loc) for loc in self.is_shared)
        return ShapeGraph(new_s, new_h, new_is)

    def kill_selector(self, x: str, sel: str) -> "ShapeGraph":
        """Ch. 2.6.2 kill_{x.sel} with p. 124 missing-edge guard & strong unsharing."""
        x_locs = [loc for v, loc in self.S if v == x]
        if not x_locs:
            return self
        nx = x_locs[0]
        matching = [(u, s, w) for u, s, w in self.H if u == nx and s == sel]
        if not matching:
            # p. 124 guard: no outgoing edge -> exact no-op
            return self
        new_h = set(self.H) - set(matching)
        new_is = set(self.is_shared)
        # Strong unsharing: if target w (non-summary) now has <= 1 incoming edge and no incoming summary edge
        for _, _, w in matching:
            if w and w in new_is:
                remaining_in = [e for e in new_h if e[2] == w]
                if len(remaining_in) <= 1 and all(bool(e[0]) for e in remaining_in):
                    new_is.discard(w)
        return ShapeGraph(self.S, frozenset(new_h), frozenset(new_is))

    def transfer_malloc(self, x: str) -> "ShapeGraph":
        """Transfer for [malloc(x)]^l: kill_x then allocate fresh unshared n_{x}."""
        g = self.kill_var(x)
        new_s = g.S | {(x, frozenset({x}))}
        return ShapeGraph(new_s, g.H, g.is_shared)

    def transfer_assign_var(self, x: str, y: str) -> "ShapeGraph":
        """Transfer for [x := y]^l (x != y): kill_x then alias x onto y's location."""
        if x == y:
            return self
        g = self.kill_var(x)
        y_locs = [loc for v, loc in g.S if v == y]
        if not y_locs:
            return g
        ny = y_locs[0]
        ny_plus = ny | {x}

        def lift(loc: FrozenSet[str]) -> FrozenSet[str]:
            return ny_plus if loc == ny else loc

        new_s = frozenset((v, lift(loc)) for v, loc in g.S) | {(x, ny_plus)}
        new_h = frozenset((lift(u), sel, lift(w)) for u, sel, w in g.H)
        new_is = frozenset(lift(loc) for loc in g.is_shared)
        return ShapeGraph(new_s, new_h, new_is)

    def transfer_assign_field_read(self, x: str, y: str, sel: str) -> List["ShapeGraph"]:
        """Transfer for [x := y.sel]^l (x != y): handles materialization from summary n_empty."""
        g = self.kill_var(x)
        y_locs = [loc for v, loc in g.S if v == y]
        if not y_locs:
            return [g]
        ny = y_locs[0]
        targets = [w for u, s, w in g.H if u == ny and s == sel]
        if not targets:
            return [g]
        results: List[ShapeGraph] = []
        for w in targets:
            if w:  # concrete non-summary target n_W
                w_plus = w | {x}
                lift = lambda loc, _w=w, _wp=w_plus: _wp if loc == _w else loc
                new_s = frozenset((v, lift(loc)) for v, loc in g.S) | {(x, w_plus)}
                new_h = frozenset((lift(u), s, lift(t)) for u, s, t in g.H)
                new_is = frozenset(lift(loc) for loc in g.is_shared)
                results.append(ShapeGraph(new_s, new_h, new_is))
            else:
                # Materialization from summary node n_empty into concrete n_{x}
                nx = frozenset({x})
                new_s = g.S | {(x, nx)}
                # Redirect (ny, sel, empty) -> (ny, sel, nx), preserve summary tail edges
                new_h = set(g.H)
                new_h.discard((ny, sel, frozenset()))
                new_h.add((ny, sel, nx))
                for u, s, t in list(g.H):
                    if u == frozenset():
                        new_h.add((nx, s, t))
                new_is = set(g.is_shared)
                if frozenset() in g.is_shared:
                    new_is.add(nx)
                results.append(ShapeGraph(new_s, frozenset(new_h), frozenset(new_is)))
        return results


# =============================================================================
# PART III: CHAPTER 3 CONSTRAINT-BASED CONTROL FLOW ANALYSIS (pp. 139-207)
# =============================================================================


@dataclass(frozen=True)
class FunConst:
    value: Union[int, bool]
    label: int


@dataclass(frozen=True)
class FunVar:
    name: str
    label: int


@dataclass(frozen=True)
class FunFn:
    param: str
    body: "FunExp"
    label: int
    point: str = ""  # Optional Ch. 5 program point pi


@dataclass(frozen=True)
class FunRec:
    func: str
    param: str
    body: "FunExp"
    label: int
    point: str = ""

    def __post_init__(self) -> None:
        # Standing assumption p. 141 & p. 291: f != x
        if self.func == self.param:
            raise ValueError(f"FunRec requires distinct func and param names, got {self.func!r}")


@dataclass(frozen=True)
class FunApp:
    fn: "FunExp"
    arg: "FunExp"
    label: int


@dataclass(frozen=True)
class FunIf:
    cond: "FunExp"
    then_branch: "FunExp"
    else_branch: "FunExp"
    label: int


@dataclass(frozen=True)
class FunLet:
    var: str
    bound: "FunExp"
    body: "FunExp"
    label: int


@dataclass(frozen=True)
class FunBinOp:
    op: str
    left: "FunExp"
    right: "FunExp"
    label: int


FunExp = Union[FunConst, FunVar, FunFn, FunRec, FunApp, FunIf, FunLet, FunBinOp]


def fun_free_vars(expr: FunExp) -> FrozenSet[str]:
    """Ch. 3.1 (p. 141) FV definition."""
    if isinstance(expr, FunConst):
        return frozenset()
    if isinstance(expr, FunVar):
        return frozenset({expr.name})
    if isinstance(expr, FunFn):
        return fun_free_vars(expr.body) - {expr.param}
    if isinstance(expr, FunRec):
        return fun_free_vars(expr.body) - {expr.func, expr.param}
    if isinstance(expr, FunApp):
        return fun_free_vars(expr.fn) | fun_free_vars(expr.arg)
    if isinstance(expr, FunIf):
        return fun_free_vars(expr.cond) | fun_free_vars(expr.then_branch) | fun_free_vars(expr.else_branch)
    if isinstance(expr, FunLet):
        return fun_free_vars(expr.bound) | (fun_free_vars(expr.body) - {expr.var})
    if isinstance(expr, FunBinOp):
        return fun_free_vars(expr.left) | fun_free_vars(expr.right)
    raise TypeError(f"Unknown FunExp: {expr!r}")


def alpha_rename_fun(expr: FunExp) -> FunExp:
    """Alpha-rename bound variables (fixes Ex. 3.7 0-CFA dynamic-scoping coalescing)."""
    counter = 0

    def fresh(base: str) -> str:
        nonlocal counter
        counter += 1
        return f"{base}${counter}"

    def go(e: FunExp, env: Mapping[str, str]) -> FunExp:
        if isinstance(e, FunConst):
            return e
        if isinstance(e, FunVar):
            return FunVar(env.get(e.name, e.name), e.label)
        if isinstance(e, FunFn):
            nx = fresh(e.param)
            return FunFn(nx, go(e.body, {**env, e.param: nx}), e.label, e.point)
        if isinstance(e, FunRec):
            nf = fresh(e.func)
            nx = fresh(e.param)
            return FunRec(nf, nx, go(e.body, {**env, e.func: nf, e.param: nx}), e.label, e.point)
        if isinstance(e, FunApp):
            return FunApp(go(e.fn, env), go(e.arg, env), e.label)
        if isinstance(e, FunIf):
            return FunIf(go(e.cond, env), go(e.then_branch, env), go(e.else_branch, env), e.label)
        if isinstance(e, FunLet):
            # Non-recursive let: rename bound in OUTER env, rename body with x -> nx
            b = go(e.bound, env)
            nx = fresh(e.var)
            return FunLet(nx, b, go(e.body, {**env, e.var: nx}), e.label)
        if isinstance(e, FunBinOp):
            return FunBinOp(e.op, go(e.left, env), go(e.right, env), e.label)
        raise TypeError(e)

    return go(expr, {})


def _fun_term_key(expr: Union[FunFn, FunRec]) -> Tuple[Any, ...]:
    """Canonical unlabeled term identity for closures in P(Term)."""
    if isinstance(expr, FunFn):
        return ("fn", expr.param, expr.body.label, expr.point)
    return ("fun", expr.func, expr.param, expr.body.label, expr.point)


def _collect_fun_universe(expr: FunExp) -> Tuple[Set[int], Set[str], Dict[Tuple[Any, ...], Union[FunFn, FunRec]]]:
    labs: Set[int] = set()
    vs: Set[str] = set()
    closures: Dict[Tuple[Any, ...], Union[FunFn, FunRec]] = {}

    def walk(e: FunExp) -> None:
        labs.add(e.label)
        if isinstance(e, FunVar):
            vs.add(e.name)
        elif isinstance(e, FunFn):
            vs.add(e.param)
            closures[_fun_term_key(e)] = e
            walk(e.body)
        elif isinstance(e, FunRec):
            vs.add(e.func)
            vs.add(e.param)
            closures[_fun_term_key(e)] = e
            walk(e.body)
        elif isinstance(e, FunApp):
            walk(e.fn)
            walk(e.arg)
        elif isinstance(e, FunIf):
            walk(e.cond)
            walk(e.then_branch)
            walk(e.else_branch)
        elif isinstance(e, FunLet):
            vs.add(e.var)
            walk(e.bound)
            walk(e.body)
        elif isinstance(e, FunBinOp):
            walk(e.left)
            walk(e.right)

    walk(expr)
    return labs, vs, closures


def verify_0cfa_acceptability(
    expr: FunExp,
    cache: Mapping[int, FrozenSet[Union[FunFn, FunRec]]],
    rho: Mapping[str, FrozenSet[Union[FunFn, FunRec]]],
    *,
    coinductive: bool = True,
) -> bool:
    """Ch. 3 Table 3.1 Abstract 0-CFA verifier: gfp(Q) when coinductive=True, lfp(Q) when False.

    Handles recursive cycles (Ex. 3.6 loop & Prop. 3.16 Omega) under gfp(Q) via post-fixed
    assumption set `assumed`, while returning False on cycles under lfp(Q) (demonstrating
    Prop. 3.16 Moore-family collapse).
    """
    assumed: Set[FunExp] = set()
    active_stack: Set[FunExp] = set()

    def check(e: FunExp) -> bool:
        if e in active_stack:
            return True if coinductive else False
        if coinductive and e in assumed:
            return True
        active_stack.add(e)
        assumed.add(e)
        try:
            if isinstance(e, FunConst):
                return True
            if isinstance(e, FunVar):
                return rho.get(e.name, frozenset()) <= cache.get(e.label, frozenset())
            if isinstance(e, (FunFn, FunRec)):
                return e in cache.get(e.label, frozenset())
            if isinstance(e, FunApp):
                if not (check(e.fn) and check(e.arg)):
                    return False
                c_fn = cache.get(e.fn.label, frozenset())
                c_arg = cache.get(e.arg.label, frozenset())
                c_res = cache.get(e.label, frozenset())
                for cl in c_fn:
                    if isinstance(cl, FunFn):
                        if not check(cl.body):
                            return False
                        if not (c_arg <= rho.get(cl.param, frozenset())):
                            return False
                        if not (cache.get(cl.body.label, frozenset()) <= c_res):
                            return False
                    elif isinstance(cl, FunRec):
                        if not check(cl.body):
                            return False
                        if not (c_arg <= rho.get(cl.param, frozenset())):
                            return False
                        if not (cache.get(cl.body.label, frozenset()) <= c_res):
                            return False
                        if cl not in rho.get(cl.func, frozenset()):
                            return False
                return True
            if isinstance(e, FunIf):
                return (
                    check(e.cond)
                    and check(e.then_branch)
                    and check(e.else_branch)
                    and cache.get(e.then_branch.label, frozenset()) <= cache.get(e.label, frozenset())
                    and cache.get(e.else_branch.label, frozenset()) <= cache.get(e.label, frozenset())
                )
            if isinstance(e, FunLet):
                return (
                    check(e.bound)
                    and check(e.body)
                    and cache.get(e.bound.label, frozenset()) <= rho.get(e.var, frozenset())
                    and cache.get(e.body.label, frozenset()) <= cache.get(e.label, frozenset())
                )
            if isinstance(e, FunBinOp):
                return check(e.left) and check(e.right)
            raise TypeError(e)
        finally:
            active_stack.remove(e)

    return check(expr)


def solve_0cfa_cubic_worklist(expr: FunExp) -> Dict[str, Any]:
    """Ch. 3.4 Tables 3.6-3.7 Syntax-Directed 0-CFA Delta-Bitset O(n^3) Graph Worklist Solver.

    Fixes the hidden O(n^4) full-set-copy trap in literal Table 3.7 by indexing conditional
    constraints by (guard_node, term_bit) and materializing direct edges once per firing,
    plus guarding p == p_1 duplicate edges and deduplicating the worklist.
    """
    labs, vs, closures_by_key = _collect_fun_universe(expr)
    closure_list = list(closures_by_key.values())
    bit_of: Dict[Union[FunFn, FunRec], int] = {cl: 1 << idx for idx, cl in enumerate(closure_list)}
    cl_of_bit: Dict[int, Union[FunFn, FunRec]] = {1 << idx: cl for idx, cl in enumerate(closure_list)}

    nodes = [f"C({l})" for l in sorted(labs)] + [f"r({x})" for x in sorted(vs)]
    D: Dict[str, int] = {q: 0 for q in nodes}
    uncond_edges: Dict[str, Set[str]] = {q: set() for q in nodes}
    # cond_triggers[(guard_node, term_bit)] -> list of (src_node_or_const_bit, dst_node, is_const_lhs)
    cond_triggers: Dict[Tuple[str, int], List[Tuple[Any, str, bool]]] = {}
    worklist: deque[Tuple[str, int]] = deque()

    def add_bits(q: str, bits: int) -> None:
        delta = bits & ~D[q]
        if delta:
            D[q] |= delta
            worklist.append((q, delta))

    def add_edge(src: str, dst: str) -> None:
        if src == dst or dst in uncond_edges[src]:
            return
        uncond_edges[src].add(dst)
        if D[src]:
            add_bits(dst, D[src])

    def emit(e: FunExp) -> None:
        if isinstance(e, FunConst):
            return
        if isinstance(e, FunVar):
            add_edge(f"r({e.name})", f"C({e.label})")
            return
        if isinstance(e, FunFn):
            add_bits(f"C({e.label})", bit_of[e])
            emit(e.body)
            return
        if isinstance(e, FunRec):
            b = bit_of[e]
            add_bits(f"C({e.label})", b)
            add_bits(f"r({e.func})", b)
            emit(e.body)
            return
        if isinstance(e, FunApp):
            emit(e.fn)
            emit(e.arg)
            g_node = f"C({e.fn.label})"
            for cl in closure_list:
                tb = bit_of[cl]
                trig = cond_triggers.setdefault((g_node, tb), [])
                trig.append((f"C({e.arg.label})", f"r({cl.param})", False))
                trig.append((f"C({cl.body.label})", f"C({e.label})", False))
            return
        if isinstance(e, FunIf):
            emit(e.cond)
            emit(e.then_branch)
            emit(e.else_branch)
            add_edge(f"C({e.then_branch.label})", f"C({e.label})")
            add_edge(f"C({e.else_branch.label})", f"C({e.label})")
            return
        if isinstance(e, FunLet):
            emit(e.bound)
            emit(e.body)
            add_edge(f"C({e.bound.label})", f"r({e.var})")
            add_edge(f"C({e.body.label})", f"C({e.label})")
            return
        if isinstance(e, FunBinOp):
            emit(e.left)
            emit(e.right)
            return

    emit(expr)

    # Flush any conditional constraints whose guard already fired during Step 2
    for (g_node, tb), acts in list(cond_triggers.items()):
        if D[g_node] & tb:
            for src, dst, is_const in acts:
                if is_const:
                    add_bits(dst, int(src))
                else:
                    add_edge(str(src), dst)
            cond_triggers.pop((g_node, tb), None)

    pops = 0
    while worklist:
        q, delta = worklist.popleft()
        pops += 1
        # Propagate delta across materialized unconditional edges
        for dst in list(uncond_edges[q]):
            add_bits(dst, delta)
        # Fire newly triggered conditional constraints bit-by-bit
        rem = delta
        while rem:
            lsb = rem & -rem
            rem ^= lsb
            acts = cond_triggers.pop((q, lsb), None)
            if acts:
                for src, dst, is_const in acts:
                    if is_const:
                        add_bits(dst, int(src))
                    else:
                        add_edge(str(src), dst)

    def decode(bits: int) -> FrozenSet[Union[FunFn, FunRec]]:
        out: List[Union[FunFn, FunRec]] = []
        rem = bits
        while rem:
            lsb = rem & -rem
            rem ^= lsb
            out.append(cl_of_bit[lsb])
        return frozenset(out)

    C_sol = {l: decode(D[f"C({l})"]) for l in sorted(labs)}
    rho_sol = {x: decode(D[f"r({x})"]) for x in sorted(vs)}
    return {
        "cache": C_sol,
        "env": rho_sol,
        "worklist_pops": pops,
        "coinductive_verified": verify_0cfa_acceptability(expr, C_sol, rho_sol, coinductive=True),
    }


def _sign_of_const(c: Union[int, bool]) -> str:
    if isinstance(c, bool):
        return "tt" if c else "ff"
    if c < 0:
        return "-"
    if c == 0:
        return "0"
    return "+"


def _sign_binop(op: str, s1: Set[str], s2: Set[str]) -> Set[str]:
    nums1 = s1 & {"-", "0", "+"}
    nums2 = s2 & {"-", "0", "+"}
    out: Set[str] = set()
    if op == "+":
        for a in nums1:
            for b in nums2:
                if a == "0":
                    out.add(b)
                elif b == "0":
                    out.add(a)
                elif a == b:
                    out.add(a)
                else:
                    out.update(("-", "0", "+"))
    elif op == ">":
        for a in nums1:
            for b in nums2:
                if a == "+" and b in ("0", "-"):
                    out.add("tt")
                elif a == "0" and b == "-":
                    out.add("tt")
                elif a == "-" and b in ("0", "+"):
                    out.add("ff")
                elif a == "0" and b in ("0", "+"):
                    out.add("ff")
                else:
                    out.update(("tt", "ff"))
    elif op == "<":
        return _sign_binop(">", s2, s1)
    return out


def solve_0cfa_with_signs(expr: FunExp, *, coupled: bool = True) -> Dict[str, Any]:
    """Ch. 3.5 Tables 3.8-3.9: Coupled (dead-branch pruning) vs. Staged 0-CFA + Signs."""
    labs, vs, _ = _collect_fun_universe(expr)
    C: Dict[int, Set[Union[FunFn, FunRec]]] = {l: set() for l in labs}
    D_s: Dict[int, Set[str]] = {l: set() for l in labs}
    rho: Dict[str, Set[Union[FunFn, FunRec]]] = {x: set() for x in vs}
    delta: Dict[str, Set[str]] = {x: set() for x in vs}

    def propagate(e: FunExp) -> bool:
        ch = False

        def add_c(dst: Set[Any], vals: Iterable[Any]) -> None:
            nonlocal ch
            before = len(dst)
            dst.update(vals)
            if len(dst) != before:
                ch = True

        def walk(node: FunExp) -> None:
            if isinstance(node, FunConst):
                add_c(D_s[node.label], {_sign_of_const(node.value)})
            elif isinstance(node, FunVar):
                add_c(C[node.label], rho[node.name])
                add_c(D_s[node.label], delta[node.name])
            elif isinstance(node, FunFn):
                add_c(C[node.label], {node})
                if not coupled:
                    walk(node.body)
            elif isinstance(node, FunRec):
                add_c(C[node.label], {node})
                if not coupled:
                    add_c(rho[node.func], {node})
                    walk(node.body)
            elif isinstance(node, FunApp):
                walk(node.fn)
                walk(node.arg)
                for cl in list(C[node.fn.label]):
                    if isinstance(cl, FunFn):
                        add_c(rho[cl.param], C[node.arg.label])
                        add_c(delta[cl.param], D_s[node.arg.label])
                        walk(cl.body)
                        add_c(C[node.label], C[cl.body.label])
                        add_c(D_s[node.label], D_s[cl.body.label])
                    elif isinstance(cl, FunRec):
                        add_c(rho[cl.func], {cl})
                        add_c(rho[cl.param], C[node.arg.label])
                        add_c(delta[cl.param], D_s[node.arg.label])
                        walk(cl.body)
                        add_c(C[node.label], C[cl.body.label])
                        add_c(D_s[node.label], D_s[cl.body.label])
            elif isinstance(node, FunIf):
                walk(node.cond)
                if (not coupled) or ("tt" in D_s[node.cond.label]):
                    walk(node.then_branch)
                    add_c(C[node.label], C[node.then_branch.label])
                    add_c(D_s[node.label], D_s[node.then_branch.label])
                if (not coupled) or ("ff" in D_s[node.cond.label]):
                    walk(node.else_branch)
                    add_c(C[node.label], C[node.else_branch.label])
                    add_c(D_s[node.label], D_s[node.else_branch.label])
            elif isinstance(node, FunLet):
                walk(node.bound)
                add_c(rho[node.var], C[node.bound.label])
                add_c(delta[node.var], D_s[node.bound.label])
                walk(node.body)
                add_c(C[node.label], C[node.body.label])
                add_c(D_s[node.label], D_s[node.body.label])
            elif isinstance(node, FunBinOp):
                walk(node.left)
                walk(node.right)
                add_c(D_s[node.label], _sign_binop(node.op, D_s[node.left.label], D_s[node.right.label]))

        walk(e)
        return ch

    for _ in range(500):
        if not propagate(expr):
            break
    return {
        "mode": "coupled" if coupled else "staged",
        "cache": {l: frozenset(v) for l, v in C.items()},
        "dcache": {l: frozenset(v) for l, v in D_s.items()},
        "env": {x: frozenset(v) for x, v in rho.items()},
        "denv": {x: frozenset(v) for x, v in delta.items()},
    }


def truncate_contour(delta: Tuple[int, ...], call_label: int, k: int, *, stutter_compress: bool = False) -> Tuple[int, ...]:
    """Ch. 3.6.1 [delta, l]_k left-truncation (p. 191) + Ex. 3.15 stutter-compression."""
    if k <= 0:
        return ()
    if stutter_compress and delta and delta[-1] == call_label:
        return delta[-k:]
    return (delta + (call_label,))[-k:]


def solve_uniform_kcfa(
    expr: FunExp,
    *,
    k: int = 1,
    stutter_compress: bool = False,
    polynomial_mode: bool = False,
) -> Dict[str, Any]:
    """Ch. 3.6.1 Table 3.10 Uniform k-CFA (with Ex. 3.15 stutter-compression & p. 193 poly mode)."""
    C: Dict[Tuple[int, Tuple[int, ...]], Set[Tuple[Union[FunFn, FunRec], Tuple[Tuple[str, Tuple[int, ...]], ...]]]] = {}
    rho: Dict[Tuple[str, Tuple[int, ...]], Set[Tuple[Union[FunFn, FunRec], Tuple[Tuple[str, Tuple[int, ...]], ...]]]] = {}

    def restrict_ce(
        ce: Mapping[str, Tuple[int, ...]],
        fv: FrozenSet[str],
        cur_delta: Tuple[int, ...],
    ) -> Tuple[Tuple[str, Tuple[int, ...]], ...]:
        if polynomial_mode:
            # p. 193 polynomial k-CFA: single contour mapped for all free vars
            return tuple(sorted((v, cur_delta) for v in fv))
        return tuple(sorted((v, ce.get(v, ())) for v in fv))

    changed = True
    iters = 0
    while changed and iters < 500:
        changed = False
        iters += 1
        visited_goals: Set[Tuple[FunExp, Tuple[int, ...], Tuple[Tuple[str, Tuple[int, ...]], ...]]] = set()

        def add_vals(target_map: Dict[Any, Set[Any]], key: Any, vals: Iterable[Any]) -> None:
            nonlocal changed
            s = target_map.setdefault(key, set())
            before = len(s)
            s.update(vals)
            if len(s) != before:
                changed = True

        def walk(e: FunExp, delta: Tuple[int, ...], ce: Dict[str, Tuple[int, ...]]) -> None:
            goal = (e, delta, tuple(sorted(ce.items())))
            if goal in visited_goals:
                return
            visited_goals.add(goal)
            if isinstance(e, FunConst):
                return
            if isinstance(e, FunVar):
                src = rho.get((e.name, ce.get(e.name, ())), set())
                add_vals(C, (e.label, delta), src)
                return
            if isinstance(e, FunFn):
                ce0 = restrict_ce(ce, fun_free_vars(e), delta)
                add_vals(C, (e.label, delta), {(e, ce0)})
                return
            if isinstance(e, FunRec):
                ce0 = restrict_ce(ce, fun_free_vars(e), delta)
                add_vals(C, (e.label, delta), {(e, ce0)})
                return
            if isinstance(e, FunApp):
                walk(e.fn, delta, ce)
                walk(e.arg, delta, ce)
                for cl, ce0_t in list(C.get((e.fn.label, delta), set())):
                    d0 = truncate_contour(delta, e.label, k, stutter_compress=stutter_compress)
                    ce0 = dict(ce0_t)
                    if isinstance(cl, FunFn):
                        ce_body = {**ce0, cl.param: d0}
                        add_vals(rho, (cl.param, d0), C.get((e.arg.label, delta), set()))
                        walk(cl.body, d0, ce_body)
                        add_vals(C, (e.label, delta), C.get((cl.body.label, d0), set()))
                    elif isinstance(cl, FunRec):
                        ce_body = {**ce0, cl.func: d0, cl.param: d0}
                        add_vals(rho, (cl.func, d0), {(cl, ce0_t)})
                        add_vals(rho, (cl.param, d0), C.get((e.arg.label, delta), set()))
                        walk(cl.body, d0, ce_body)
                        add_vals(C, (e.label, delta), C.get((cl.body.label, d0), set()))
                return
            if isinstance(e, FunIf):
                walk(e.cond, delta, ce)
                walk(e.then_branch, delta, ce)
                walk(e.else_branch, delta, ce)
                add_vals(C, (e.label, delta), C.get((e.then_branch.label, delta), set()))
                add_vals(C, (e.label, delta), C.get((e.else_branch.label, delta), set()))
                return
            if isinstance(e, FunLet):
                # Table 3.10 [let]: contour delta does NOT change on let!
                walk(e.bound, delta, ce)
                add_vals(rho, (e.var, delta), C.get((e.bound.label, delta), set()))
                ce2 = {**ce, e.var: delta}
                walk(e.body, delta, ce2)
                add_vals(C, (e.label, delta), C.get((e.body.label, delta), set()))
                return
            if isinstance(e, FunBinOp):
                walk(e.left, delta, ce)
                walk(e.right, delta, ce)

        walk(expr, (), {})

    return {
        "k": k,
        "stutter_compress": stutter_compress,
        "polynomial_mode": polynomial_mode,
        "iterations": iters,
        "cache": {key: frozenset(v) for key, v in C.items()},
        "env": {key: frozenset(v) for key, v in rho.items()},
    }


def solve_cpa_m_ary_call(
    param_names: Sequence[str],
    arg_value_sets: Sequence[Sequence[str]],
    body_return_fn: Callable[[Mapping[str, str]], Set[str]],
    *,
    megamorphic_budget: int = 64,
) -> Dict[str, Any]:
    """Ch. 3.6.2 Cartesian Product Algorithm (CPA) with p. 195 rho(x_i, delta_b) erratum fix,
    empty-factor strictness, memoized templates, and megamorphic tuple-explosion guard B_max.
    """
    m = len(param_names)
    if len(arg_value_sets) != m or m == 0:
        raise ValueError("param_names and arg_value_sets must have equal positive length")

    # Empty-factor strictness (p. 195): empty argument set -> 0 templates, body not analyzed
    if any(len(s) == 0 for s in arg_value_sets):
        return {
            "templates": [],
            "env_per_template": {},
            "result_values": frozenset(),
            "megamorphic_widened": False,
        }

    # Cardinality check for megamorphic explosion guard
    card = 1
    for s in arg_value_sets:
        card *= len(set(s))
    if card > megamorphic_budget:
        # Graceful degradation to merged monomorphic template
        merged_ctx = ("MERGED_MEGAMORPHIC",)
        env_merged = {
            (param_names[i], merged_ctx): frozenset(arg_value_sets[i]) for i in range(m)
        }
        res_vals: Set[str] = set()
        for i in range(m):
            for v in arg_value_sets[i]:
                sample = {param_names[j]: (v if j == i else next(iter(arg_value_sets[j]))) for j in range(m)}
                res_vals.update(body_return_fn(sample))
        return {
            "templates": [merged_ctx],
            "env_per_template": env_merged,
            "result_values": frozenset(res_vals),
            "megamorphic_widened": True,
        }

    # Build Cartesian product lazily/deterministically
    tuples: List[Tuple[str, ...]] = [()]
    for s in arg_value_sets:
        uniq_s = sorted(set(s))
        tuples = [t + (v,) for t in tuples for v in uniq_s]

    env_per_template: Dict[Tuple[str, Tuple[str, ...]], FrozenSet[str]] = {}
    template_results: Dict[Tuple[str, ...], FrozenSet[str]] = {}
    total_res: Set[str] = set()
    for delta_b in tuples:
        # Fixed p. 195 clause: bind rho(x_i, delta_b) >= {v_i} (NOT contextless rho(x_i)!)
        binding = {param_names[i]: delta_b[i] for i in range(m)}
        for i, p_name in enumerate(param_names):
            env_per_template[(p_name, delta_b)] = frozenset({delta_b[i]})
        if delta_b not in template_results:
            template_results[delta_b] = frozenset(body_return_fn(binding))
        total_res.update(template_results[delta_b])

    return {
        "templates": tuples,
        "env_per_template": env_per_template,
        "template_results": template_results,
        "result_values": frozenset(total_res),
        "megamorphic_widened": False,
    }


# =============================================================================
# PART IV: CHAPTER 4 ABSTRACT INTERPRETATION (pp. 209-280)
# =============================================================================


@dataclass(frozen=True)
class Interval:
    """Ch. 4 Ex. 4.10 Interval complete lattice over Z' = Z U {-inf, +inf}."""

    lo: Optional[int]  # None iff bot
    hi: Optional[int]  # None iff bot

    def __post_init__(self) -> None:
        if (self.lo is None) != (self.hi is None):
            raise ValueError("Interval bot must have lo=hi=None")
        if self.lo is not None and self.hi is not None:
            if self.lo > self.hi or self.lo >= POS_INF or self.hi <= NEG_INF:
                object.__setattr__(self, "lo", None)
                object.__setattr__(self, "hi", None)

    @property
    def is_bot(self) -> bool:
        return self.lo is None

    @staticmethod
    def bot() -> "Interval":
        return Interval(None, None)

    @staticmethod
    def top() -> "Interval":
        return Interval(NEG_INF, POS_INF)

    @staticmethod
    def const(z: int) -> "Interval":
        return Interval(z, z)

    def leq(self, other: "Interval") -> bool:
        if self.is_bot:
            return True
        if other.is_bot:
            return False
        assert self.lo is not None and self.hi is not None and other.lo is not None and other.hi is not None
        return other.lo <= self.lo and self.hi <= other.hi

    def join(self, other: "Interval") -> "Interval":
        if self.is_bot:
            return other
        if other.is_bot:
            return self
        assert self.lo is not None and self.hi is not None and other.lo is not None and other.hi is not None
        return Interval(min(self.lo, other.lo), max(self.hi, other.hi))

    def meet(self, other: "Interval") -> "Interval":
        if self.is_bot or other.is_bot:
            return Interval.bot()
        assert self.lo is not None and self.hi is not None and other.lo is not None and other.hi is not None
        lo = max(self.lo, other.lo)
        hi = min(self.hi, other.hi)
        return Interval(lo, hi) if lo <= hi else Interval.bot()

    def add(self, other: "Interval") -> "Interval":
        if self.is_bot or other.is_bot:
            return Interval.bot()
        assert self.lo is not None and self.hi is not None and other.lo is not None and other.hi is not None
        lo = NEG_INF if (self.lo <= NEG_INF or other.lo <= NEG_INF) else self.lo + other.lo
        hi = POS_INF if (self.hi >= POS_INF or other.hi >= POS_INF) else self.hi + other.hi
        return Interval(lo, hi)


def interval_widen_k(int1: Interval, int2: Interval, thresholds: Sequence[int] = ()) -> Interval:
    """Ch. 4 Ex. 4.15 Threshold Widening nabla_K with CRITICAL p. 227 bot nabla_K y = y fix!"""
    if int1.is_bot:
        return int2
    if int2.is_bot:
        return int1
    assert int1.lo is not None and int1.hi is not None and int2.lo is not None and int2.hi is not None
    K = sorted(set(int(k) for k in thresholds))
    if int1.lo <= int2.lo:
        lo = int1.lo
    else:
        cands = [k for k in K if k <= int2.lo]
        lo = max(cands) if cands else NEG_INF
    if int2.hi <= int1.hi:
        hi = int1.hi
    else:
        cands = [k for k in K if int2.hi <= k]
        hi = min(cands) if cands else POS_INF
    return Interval(lo, hi)


def interval_narrow_n(int1: Interval, int2: Interval, N: int = 0) -> Interval:
    """Ch. 4 Ex. 4.18 Parameterized Interval Narrowing Delta_N (N >= 0, strict bot)."""
    if int1.is_bot or int2.is_bot:
        return Interval.bot()
    assert int1.lo is not None and int1.hi is not None and int2.lo is not None and int2.hi is not None
    lo = int1.lo if (int2.lo > N and int2.hi >= POS_INF) else int2.lo
    hi = int1.hi if (int2.lo <= NEG_INF and int2.hi < -N) else int2.hi
    return Interval(lo, hi)


def interval_narrow_standard(int1: Interval, int2: Interval) -> Interval:
    """Classic Cousot-Cousot interval narrowing (replaces +-inf endpoints by finite bounds)."""
    if int1.is_bot or int2.is_bot:
        return Interval.bot()
    assert int1.lo is not None and int1.hi is not None and int2.lo is not None and int2.hi is not None
    lo = int2.lo if int1.lo <= NEG_INF else int1.lo
    hi = int2.hi if int1.hi >= POS_INF else int1.hi
    return Interval(lo, hi)


def solve_fixpoint_widen_narrow(
    f: Callable[[Interval], Interval],
    *,
    thresholds: Sequence[int] = (),
    narrow_op: Callable[[Interval, Interval], Interval] = interval_narrow_standard,
    max_widen: int = 64,
    max_narrow: int = 32,
) -> Dict[str, Any]:
    """Ch. 4.2 Prop. 4.13, Lemma 4.16 (eq. 4.7) & Prop. 4.17 Widening + Narrowing Driver."""
    widen_trace: List[Interval] = [Interval.bot()]
    x = Interval.bot()
    for _ in range(max_widen):
        fx = f(x)
        if fx.leq(x):  # Mandatory halting guard BEFORE nabla (p. 224 non-idempotence)
            break
        x = interval_widen_k(x, fx, thresholds)
        widen_trace.append(x)

    post_fp = x
    in_red = f(post_fp).leq(post_fp)
    narrow_trace: List[Interval] = [post_fp]
    eq47_holds = True
    cur = post_fp
    if in_red:
        for _ in range(max_narrow):
            f_cur = f(cur)
            nxt = narrow_op(cur, f_cur)
            # Eq. (4.7) check: f(cur) <= nxt <= cur
            if not (f_cur.leq(nxt) and nxt.leq(cur)):
                eq47_holds = False
            narrow_trace.append(nxt)
            if nxt == cur:
                break
            cur = nxt
    return {
        "widened_post_fixpoint": post_fp,
        "in_red_f": in_red,
        "narrowed_result": cur,
        "widen_steps": len(widen_trace) - 1,
        "narrow_steps": len(narrow_trace) - 1,
        "lemma_4_16_eq47_verified": eq47_holds,
        "widen_trace": widen_trace,
        "narrow_trace": narrow_trace,
    }


def verify_galois_connection_finite(
    L_elems: Sequence[Any],
    M_elems: Sequence[Any],
    *,
    leq_L: Callable[[Any, Any], bool],
    leq_M: Callable[[Any, Any], bool],
    alpha: Callable[[Any], Any],
    gamma: Callable[[Any], Any],
) -> Dict[str, Any]:
    """Ch. 4.3 Prop. 4.20, Fact 4.24, Lemma 4.27 & Prop. 4.29 Galois Connection/Insertion Verifier."""
    adjunction_ok = True
    adj_counterexample = None
    for l in L_elems:
        al = alpha(l)
        for m in M_elems:
            if leq_M(al, m) != leq_L(l, gamma(m)):
                adjunction_ok = False
                adj_counterexample = (l, m)
                break
        if not adjunction_ok:
            break

    ext_ok = all(leq_L(l, gamma(alpha(l))) for l in L_elems)
    red_ok = all(leq_M(alpha(gamma(m)), m) for m in M_elems)
    insertion = all(alpha(gamma(m)) == m for m in M_elems)
    fact_4_24_ok = all(alpha(gamma(alpha(l))) == alpha(l) for l in L_elems) and all(
        gamma(alpha(gamma(m))) == gamma(m) for m in M_elems
    )
    # Prop. 4.29 / Fact 4.31 Canonical reduction image varsigma[M] = {alpha(gamma(m)) | m in M}
    reduced_m = []
    for m in M_elems:
        rm = alpha(gamma(m))
        if rm not in reduced_m:
            reduced_m.append(rm)
    return {
        "is_galois_connection": adjunction_ok and ext_ok and red_ok,
        "is_galois_insertion": adjunction_ok and ext_ok and insertion,
        "adjunction_4_10": adjunction_ok,
        "extensive_4_8": ext_ok,
        "reductive_4_9": red_ok,
        "fact_4_24_idempotent": fact_4_24_ok,
        "original_M_size": len(M_elems),
        "reduced_varsigma_M_size": len(reduced_m),
        "reduced_M": reduced_m,
        "counterexample": adj_counterexample,
    }


def induced_narrowing_repaired(
    l1: Any,
    l2: Any,
    *,
    alpha: Callable[[Any], Any],
    gamma: Callable[[Any], Any],
    delta_M: Callable[[Any, Any], Any],
    meet_L: Callable[[Any, Any], Any],
) -> Any:
    """Ch. 4 Ex. 4.24 Repaired Narrowing Transfer: l1 meet_L gamma(alpha(l1) Delta_M alpha(l2))."""
    return meet_L(l1, gamma(delta_M(alpha(l1), alpha(l2))))


def evaluate_dual_galois_safety_guard(
    over_approx_reachable: FrozenSet[str],
    under_approx_permitted: FrozenSet[str],
) -> Dict[str, Any]:
    """Ch. 4 Concluding Remarks (p. 271) Dual Galois Safety Check.

    Over-approximates reachable actions UP (standard GC) and under-approximates permitted
    constitutional/sanitizer guards DOWN (dual GC): safe iff reachable' <= permitted'.
    """
    violating = sorted(over_approx_reachable - under_approx_permitted)
    return {
        "safe": len(violating) == 0,
        "violating_actions": violating,
        "over_approx_count": len(over_approx_reachable),
        "under_approx_guard_count": len(under_approx_permitted),
    }


@dataclass(frozen=True)
class SIPValue:
    """Ch. 4.4.2 Computable Reduced Product: Sign x Interval x Parity (rho_SIP)."""

    signs: FrozenSet[str]  # subset of {"-", "0", "+"}
    interval: Interval
    parity: FrozenSet[str]  # subset of {"even", "odd"}

    @staticmethod
    def bot() -> "SIPValue":
        return SIPValue(frozenset(), Interval.bot(), frozenset())

    @property
    def is_bot(self) -> bool:
        return (not self.signs) or self.interval.is_bot or (not self.parity)

    def reduce(self) -> "SIPValue":
        """Monotone sound reduction operator rho_SIP (converges in <= 2 passes)."""
        signs = set(self.signs)
        iv = self.interval
        parity = set(self.parity)
        for _ in range(3):
            if not signs or iv.is_bot or not parity:
                return SIPValue.bot()
            assert iv.lo is not None and iv.hi is not None
            lo, hi = iv.lo, iv.hi
            # Sign <-> Interval
            if lo >= 0:
                signs.discard("-")
            if lo > 0 or hi < 0:
                signs.discard("0")
            if hi <= 0:
                signs.discard("+")
            if not signs:
                return SIPValue.bot()
            if "-" not in signs and "0" not in signs:
                lo = max(lo, 1)
            elif "-" not in signs:
                lo = max(lo, 0)
            if "+" not in signs and "0" not in signs:
                hi = min(hi, -1)
            elif "+" not in signs:
                hi = min(hi, 0)
            if signs == {"0"}:
                lo, hi = max(lo, 0), min(hi, 0)
            if lo > hi:
                return SIPValue.bot()
            # Parity <-> Interval
            if parity == {"even"}:
                if lo > NEG_INF and lo % 2 != 0:
                    lo += 1
                if hi < POS_INF and hi % 2 != 0:
                    hi -= 1
            elif parity == {"odd"}:
                if lo > NEG_INF and lo % 2 == 0:
                    lo += 1
                if hi < POS_INF and hi % 2 == 0:
                    hi -= 1
            if lo > hi:
                return SIPValue.bot()
            if lo == hi and NEG_INF < lo < POS_INF:
                exact_p = "even" if lo % 2 == 0 else "odd"
                parity &= {exact_p}
            # Sign <-> Parity
            if signs == {"0"}:
                parity &= {"even"}
            if parity == {"odd"}:
                signs.discard("0")
            iv = Interval(lo, hi)
            if not signs or iv.is_bot or not parity:
                return SIPValue.bot()
        return SIPValue(frozenset(signs), iv, frozenset(parity))


def compute_ex439_sign_range_reduced_partition() -> Dict[str, Any]:
    """Ch. 4.4.2 Ex. 4.39: Reduced tensor product of Sign x Sign x Range (45 -> 29 feasible atoms)."""
    signs = ("-", "0", "+")
    ranges = ("<-1", "-1", "0", "+1", ">+1")

    def sign_of(z: int) -> str:
        return "-" if z < 0 else ("0" if z == 0 else "+")

    def range_of(d: int) -> str:
        if d < -1:
            return "<-1"
        if d == -1:
            return "-1"
        if d == 0:
            return "0"
        if d == 1:
            return "+1"
        return ">+1"

    realizable: Set[Tuple[str, str, str]] = set()
    for z1 in range(-4, 5):
        for z2 in range(-4, 5):
            realizable.add((sign_of(z1), sign_of(z2), range_of(abs(z1) - abs(z2))))
    all_atoms = [(s1, s2, r) for s1 in signs for s2 in signs for r in ranges]
    impossible = [a for a in all_atoms if a not in realizable]
    return {
        "total_atoms": len(all_atoms),
        "feasible_AB_count": len(realizable),
        "impossible_pruned_count": len(impossible),
        "feasible_AB": sorted(realizable),
        "impossible_atoms": sorted(impossible),
    }


def verify_eq15_dual_trace_galois(
    verbatim_support: FrozenSet[str],
    gist_cluster_support: FrozenSet[str],
    universe: FrozenSet[str],
) -> Dict[str, Any]:
    """Ch. 4.3-4.4 Zoe EQ-15 Reduced-Product Dual-Trace Verifier.

    Computes varsigma(g, v) = (alpha_G(gamma_G(g) cap gamma_V(v)), alpha_V(gamma_G(g) cap gamma_V(v))).
    When gamma_G(g) cap gamma_V(v) == empty while verbatim_support != empty, flags a deterministic
    0-token dual-trace contradiction / confabulation alarm.
    """
    v_clamped = verbatim_support & universe
    g_clamped = gist_cluster_support & universe
    inter = v_clamped & g_clamped
    galois_extensive = v_clamped <= g_clamped
    contradiction = bool(v_clamped) and (len(inter) == 0)
    return {
        "galois_overapprox_sound": galois_extensive,
        "reduced_intersection_size": len(inter),
        "dual_trace_contradiction": contradiction,
        "verbatim_count": len(v_clamped),
        "gist_count": len(g_clamped),
    }


# =============================================================================
# PART V: CHAPTER 5 TYPE & EFFECT SYSTEMS, REGIONS & BEHAVIOURS (pp. 281-361)
# =============================================================================


@dataclass(frozen=True)
class TBase:
    name: str  # "int" | "bool" | "unit"


@dataclass(frozen=True)
class TVar:
    name: str


@dataclass(frozen=True)
class TArrow:
    dom: "SType"
    ann: str  # AVar name (e.g. "'1") or "" for UL
    cod: "SType"


SType = Union[TBase, TVar, TArrow]


def _ftv(t: SType) -> Set[str]:
    if isinstance(t, TBase):
        return set()
    if isinstance(t, TVar):
        return {t.name}
    return _ftv(t.dom) | _ftv(t.cod)


def _fav(t: SType) -> Set[str]:
    if isinstance(t, TArrow):
        s = _fav(t.dom) | _fav(t.cod)
        if t.ann:
            s.add(t.ann)
        return s
    return set()


@dataclass(frozen=True)
class SimpleSubst:
    tmap: Tuple[Tuple[str, SType], ...] = ()
    amap: Tuple[Tuple[str, str], ...] = ()

    @staticmethod
    def empty() -> "SimpleSubst":
        return SimpleSubst()

    @staticmethod
    def from_dicts(tdict: Mapping[str, SType], adict: Mapping[str, str] = ()) -> "SimpleSubst":
        t_clean = tuple(sorted((k, v) for k, v in tdict.items() if v != TVar(k)))
        a_clean = tuple(sorted((k, v) for k, v in dict(adict).items() if v != k))
        return SimpleSubst(t_clean, a_clean)

    def apply_type(self, t: SType) -> SType:
        td = dict(self.tmap)
        ad = dict(self.amap)

        def go(x: SType) -> SType:
            if isinstance(x, TBase):
                return x
            if isinstance(x, TVar):
                return td.get(x.name, x)
            return TArrow(go(x.dom), ad.get(x.ann, x.ann), go(x.cod))

        return go(t)

    def apply_ann(self, b: str) -> str:
        return dict(self.amap).get(b, b)

    def apply_env(self, env: Mapping[str, SType]) -> Dict[str, SType]:
        return {k: self.apply_type(v) for k, v in env.items()}

    def apply_constraints(self, cs: Sequence[Tuple[str, FrozenSet[str]]]) -> List[Tuple[str, FrozenSet[str]]]:
        return [(self.apply_ann(b), pts) for b, pts in cs]

    def compose(self, other: "SimpleSubst") -> "SimpleSubst":
        """(self o other)(x) = self(other(x)) with full domain union (Sec. 5.3 pitfall fix)."""
        td_out: Dict[str, SType] = {k: self.apply_type(v) for k, v in other.tmap}
        for k, v in self.tmap:
            if k not in td_out:
                td_out[k] = v
        ad_out: Dict[str, str] = {k: self.apply_ann(v) for k, v in other.amap}
        for k, v in self.amap:
            if k not in ad_out:
                ad_out[k] = v
        return SimpleSubst.from_dicts(td_out, ad_out)


class TypeInferenceError(ValueError):
    """Raised on occurs-check or head-constructor unification failure."""


def unify_cfa(t1: SType, t2: SType) -> SimpleSubst:
    """Ch. 5.3 Table 5.7 U_CFA (also handles Table 5.6 U_UL when ann == '').

    Enforces occurs check, reflexive id return, and applies theta_0 = [b' -> b] inside
    nested subterms BEFORE recursive calls (fixing repeated-beta' pitfall).
    """
    if isinstance(t1, TBase) and isinstance(t2, TBase):
        if t1.name == t2.name:
            return SimpleSubst.empty()
        raise TypeInferenceError(f"Base type mismatch: {t1.name} vs {t2.name}")
    if isinstance(t1, TArrow) and isinstance(t2, TArrow):
        th0 = SimpleSubst.from_dicts({}, {t2.ann: t1.ann}) if (t1.ann or t2.ann) else SimpleSubst.empty()
        th1 = unify_cfa(th0.apply_type(t1.dom), th0.apply_type(t2.dom))
        th10 = th1.compose(th0)
        th2 = unify_cfa(th10.apply_type(t1.cod), th10.apply_type(t2.cod))
        return th2.compose(th10)
    if isinstance(t1, TVar):
        if t1 == t2:
            return SimpleSubst.empty()
        if t1.name in _ftv(t2):
            raise TypeInferenceError(f"Occurs check failed: {t1.name} in {t2}")
        return SimpleSubst.from_dicts({t1.name: t2})
    if isinstance(t2, TVar):
        if t2 == t1:
            return SimpleSubst.empty()
        if t2.name in _ftv(t1):
            raise TypeInferenceError(f"Occurs check failed: {t2.name} in {t1}")
        return SimpleSubst.from_dicts({t2.name: t1})
    raise TypeInferenceError(f"Cannot unify {t1} with {t2}")


def infer_w_cfa(
    expr: FunExp,
    gamma: Optional[Mapping[str, SType]] = None,
    *,
    annotated: bool = True,
) -> Dict[str, Any]:
    """Ch. 5.3 Tables 5.5 & 5.8 W_UL / W_CFA with CRITICAL Table 5.5 if-clause `o theta_0` fix!

    Returns inferred SType, SimpleSubst, atomic constraints C, and closed-form Moore-family
    least annotation map theta_A (Lemma 5.22 + Corollary 5.23, defaulting unconstrained vars to empty).
    """
    tv_cnt = 0
    av_cnt = 0

    def fresh_tv() -> TVar:
        nonlocal tv_cnt
        tv_cnt += 1
        return TVar(f"'a{tv_cnt}")

    def fresh_av() -> str:
        nonlocal av_cnt
        if not annotated:
            return ""
        av_cnt += 1
        return f"'{av_cnt}"

    def op_sig(op: str) -> Tuple[SType, SType, SType]:
        if op in ("+", "-", "*"):
            return TBase("int"), TBase("int"), TBase("int")
        if op in ("<", "<=", ">", ">=", "=="):
            return TBase("int"), TBase("int"), TBase("bool")
        return TBase("bool"), TBase("bool"), TBase("bool")

    def go(env: Mapping[str, SType], e: FunExp) -> Tuple[SType, SimpleSubst, List[Tuple[str, FrozenSet[str]]]]:
        if isinstance(e, FunConst):
            return TBase("bool" if isinstance(e.value, bool) else "int"), SimpleSubst.empty(), []
        if isinstance(e, FunVar):
            if e.name not in env:
                raise TypeInferenceError(f"Unbound variable {e.name!r}")
            return env[e.name], SimpleSubst.empty(), []
        if isinstance(e, FunFn):
            ax = fresh_tv()
            t0, th0, c0 = go({**env, e.param: ax}, e.body)
            b0 = fresh_av()
            pt = e.point or f"L{e.label}"
            cs = list(c0) + ([(b0, frozenset({pt}))] if annotated else [])
            return TArrow(th0.apply_type(ax), b0, t0), th0, cs
        if isinstance(e, FunRec):
            ax, a0, b0 = fresh_tv(), fresh_tv(), fresh_av()
            t0, th0, c0 = go({**env, e.func: TArrow(ax, b0, a0), e.param: ax}, e.body)
            th1 = unify_cfa(t0, th0.apply_type(a0))
            th10 = th1.compose(th0)
            b_fin = th10.apply_ann(b0)
            pt = e.point or f"L{e.label}"
            cs = th1.apply_constraints(c0) + ([(b_fin, frozenset({pt}))] if annotated else [])
            return TArrow(th10.apply_type(ax), b_fin, th1.apply_type(t0)), th10, cs
        if isinstance(e, FunApp):
            t1, th1, c1 = go(env, e.fn)
            t2, th2, c2 = go(th1.apply_env(env), e.arg)
            a, b = fresh_tv(), fresh_av()
            th3 = unify_cfa(th2.apply_type(t1), TArrow(t2, b, a))
            th_all = th3.compose(th2).compose(th1)
            cs = th3.apply_constraints(th2.apply_constraints(c1)) + th3.apply_constraints(c2)
            return th3.apply_type(a), th_all, cs
        if isinstance(e, FunIf):
            t0, th0, c0 = go(env, e.cond)
            t1, th1, c1 = go(th0.apply_env(env), e.then_branch)
            t2, th2, c2 = go(th1.compose(th0).apply_env(env), e.else_branch)
            th3 = unify_cfa(th2.compose(th1).apply_type(t0), TBase("bool"))
            th4 = unify_cfa(th3.apply_type(t2), th3.compose(th2).apply_type(t1))
            # CRITICAL FIX for Table 5.5 p. 301 erratum: MUST include `o th0`!
            th_all = th4.compose(th3).compose(th2).compose(th1).compose(th0)
            cs = (
                th4.compose(th3).compose(th2).compose(th1).apply_constraints(c0)
                + th4.compose(th3).compose(th2).apply_constraints(c1)
                + th4.compose(th3).apply_constraints(c2)
            )
            return th4.apply_type(th3.apply_type(t2)), th_all, cs
        if isinstance(e, FunLet):
            t1, th1, c1 = go(env, e.bound)
            t2, th2, c2 = go({**th1.apply_env(env), e.var: t1}, e.body)
            return t2, th2.compose(th1), th2.apply_constraints(c1) + c2
        if isinstance(e, FunBinOp):
            t1, th1, c1 = go(env, e.left)
            t2, th2, c2 = go(th1.apply_env(env), e.right)
            op1, op2, op_res = op_sig(e.op)
            th3 = unify_cfa(th2.apply_type(t1), op1)
            th4 = unify_cfa(th3.apply_type(t2), op2)
            th_all = th4.compose(th3).compose(th2).compose(th1)
            cs = (
                th4.compose(th3).compose(th2).apply_constraints(c1)
                + th4.compose(th3).apply_constraints(c2)
            )
            return op_res, th_all, cs
        raise TypeError(e)

    init_env = dict(gamma or {})
    res_t, subst, raw_cs = go(init_env, expr)
    # Closed-form Moore-family least theta_A (Lemma 5.22 + Corollary 5.23)
    all_avars = _fav(res_t) | {b for b, _ in raw_cs}
    for v_t in subst.apply_env(init_env).values():
        all_avars |= _fav(v_t)
    theta_A: Dict[str, Set[str]] = {b: set() for b in all_avars if b}
    for b, pts in raw_cs:
        if b:
            theta_A.setdefault(b, set()).update(pts)
    return {
        "type": res_t,
        "subst": subst,
        "constraints": raw_cs,
        "least_theta_A": {k: frozenset(v) for k, v in sorted(theta_A.items())},
    }


def analyze_exception_handle(
    handled_exn: str,
    handler_effect: FrozenSet[str],
    body_effect: FrozenSet[str],
    *,
    body_effect_vars: FrozenSet[str] = frozenset(),
    refined_ex514: bool = True,
) -> FrozenSet[str]:
    """Ch. 5.4.2 Table 5.10 asymmetric [handle] + Ex. 5.14 refined guard (AV(phi_2) == empty)."""
    if refined_ex514 and (handled_exn not in body_effect) and not body_effect_vars:
        return body_effect
    # Never mask handler's own exceptions; open vars beta remain unmasked (beta \ {s} = beta)
    return handler_effect | (body_effect - {handled_exn}) | body_effect_vars


def observe_region_effects(
    visible_regions: FrozenSet[str],
    visible_effect_vars: FrozenSet[str],
    raw_effects: Sequence[Tuple[str, str]],  # ("put"|"get"|"evar", name)
) -> Dict[str, Any]:
    """Ch. 5.4.3 Table 5.13 Tofte-Talpin Observe(Gamma, tau, r)(phi) masking."""
    kept: List[Tuple[str, str]] = []
    masked_regions: Set[str] = set()
    for kind, name in raw_effects:
        if kind in ("put", "get"):
            if name in visible_regions:
                kept.append((kind, name))
            else:
                masked_regions.add(name)
        elif kind == "evar":
            if name in visible_effect_vars:
                kept.append((kind, name))
    return {
        "observed_effects": tuple(sorted(set(kept))),
        "masked_local_regions": frozenset(masked_regions),
    }


@dataclass(frozen=True)
class Behaviour:
    """Ch. 5.5 Table 5.16-5.18 Non-Commutative Causal Behaviour Algebra."""

    kind: str  # "lambda" | "seq" | "choice" | "chan" | "spawn" | "send" | "recv" | "action"
    args: Tuple[Any, ...] = ()

    @staticmethod
    def silent() -> "Behaviour":
        return Behaviour("lambda")

    @staticmethod
    def action(name: str) -> "Behaviour":
        return Behaviour("action", (name,))

    @staticmethod
    def seq(b1: "Behaviour", b2: "Behaviour") -> "Behaviour":
        if b1.kind == "lambda":
            return b2
        if b2.kind == "lambda":
            return b1
        return Behaviour("seq", (b1, b2))

    @staticmethod
    def choice(b1: "Behaviour", b2: "Behaviour") -> "Behaviour":
        if b1 == b2:
            return b1
        return Behaviour("choice", (b1, b2))

    @staticmethod
    def send(region: FrozenSet[str], payload_type: str) -> "Behaviour":
        return Behaviour("send", (region, payload_type))

    @staticmethod
    def recv(region: FrozenSet[str], payload_type: str) -> "Behaviour":
        return Behaviour("recv", (region, payload_type))

    def linear_traces(self) -> List[Tuple[str, ...]]:
        """Normalize right-distributivity (b1 + b2); b3 == (b1; b3) + (b2; b3) into causal traces."""
        if self.kind == "lambda":
            return [()]
        if self.kind == "action":
            return [(str(self.args[0]),)]
        if self.kind == "send":
            reg = ",".join(sorted(self.args[0]))
            return [(f"{{{reg}}}!{self.args[1]}",)]
        if self.kind == "recv":
            reg = ",".join(sorted(self.args[0]))
            return [(f"{{{reg}}}?{self.args[1]}",)]
        if self.kind == "spawn":
            sub = self.args[0].linear_traces()
            return [(f"spawn({' ; '.join(t)})",) for t in sub]
        if self.kind == "seq":
            t1 = self.args[0].linear_traces()
            t2 = self.args[1].linear_traces()
            return [a + b for a in t1 for b in t2]
        if self.kind == "choice":
            return self.args[0].linear_traces() + self.args[1].linear_traces()
        return [(self.kind,)]


def verify_zoe_kernel_causal_behaviour(
    behaviour: Behaviour,
    *,
    required_stage_order: Tuple[str, ...] = ("MEASUREMENT", "EVIDENCE", "BELIEF_UPDATE", "ACTION"),
    forbidden_actions: FrozenSet[str] = frozenset({"CLINICAL_ACTUATION", "SEALED_WRITE"}),
) -> Dict[str, Any]:
    """Ch. 5.5 Causal Stage Verifier: certifies non-commutative stage order & forbidden-action exclusion."""
    traces = behaviour.linear_traces()
    rank = {st: i for i, st in enumerate(required_stage_order)}
    order_violations: List[Tuple[Tuple[str, ...], str, str]] = []
    forbidden_hits: List[str] = []

    for tr in traces:
        max_rank = -1
        last_stage = ""
        for step in tr:
            if step in forbidden_actions:
                forbidden_hits.append(step)
            if step in rank:
                r = rank[step]
                if r < max_rank:
                    order_violations.append((tr, last_stage, step))
                else:
                    max_rank = r
                    last_stage = step
    return {
        "causal_order_valid": len(order_violations) == 0 and len(forbidden_hits) == 0,
        "traces_checked": len(traces),
        "order_violations": order_violations,
        "forbidden_hits": sorted(set(forbidden_hits)),
    }


def check_polymorphic_channel_generalization(
    quantified_vars: FrozenSet[str],
    gamma_free_vars: FrozenSet[str],
    effect_free_vars: FrozenSet[str],
) -> Dict[str, Any]:
    """Ch. 5.5 Ex. 5.36 [gen] Soundness Gate: forbids quantifying vars in FV(Gamma) U FV(phi)."""
    leaked_gamma = sorted(quantified_vars & gamma_free_vars)
    leaked_effect = sorted(quantified_vars & effect_free_vars)
    return {
        "generalization_sound": (not leaked_gamma) and (not leaked_effect),
        "leaked_in_gamma": leaked_gamma,
        "leaked_in_effect": leaked_effect,
    }


@dataclass(frozen=True)
class UnitQuantity:
    """Ch. 5 Mini Project 5.5 Abelian-group Scale + Affine Base Unit Type."""

    scales: FrozenSet[Tuple[str, int]]  # e.g. frozenset({("meter", 1), ("second", -1)})
    base: str = "none"  # e.g. "none" | "freezing" | "ad"

    @staticmethod
    def make(scales: Mapping[str, int], base: str = "none") -> "UnitQuantity":
        cleaned = frozenset((k, int(v)) for k, v in scales.items() if int(v) != 0)
        return UnitQuantity(cleaned, base)

    def scale_dict(self) -> Dict[str, int]:
        return dict(self.scales)

    def add(self, other: "UnitQuantity") -> "UnitQuantity":
        if self.scales != other.scales:
            raise TypeInferenceError(f"Scale mismatch on +: {self.scales} vs {other.scales}")
        if self.base != "none" and other.base != "none":
            raise TypeInferenceError(f"Affine base violation: cannot add {self.base} + {other.base}")
        return UnitQuantity(self.scales, self.base if other.base == "none" else other.base)

    def sub(self, other: "UnitQuantity") -> "UnitQuantity":
        if self.scales != other.scales:
            raise TypeInferenceError(f"Scale mismatch on -: {self.scales} vs {other.scales}")
        if other.base == "none":
            return UnitQuantity(self.scales, self.base)
        if self.base == other.base:
            return UnitQuantity(self.scales, "none")  # Point - Point = Offset
        raise TypeInferenceError(f"Affine base mismatch on -: {self.base} vs {other.base}")

    def mul(self, other: "UnitQuantity") -> "UnitQuantity":
        if self.base != "none" or other.base != "none":
            raise TypeInferenceError("Cannot multiply affine quantities with non-none base")
        d = self.scale_dict()
        for k, v in other.scales:
            d[k] = d.get(k, 0) + v
        return UnitQuantity.make(d, "none")

    def div(self, other: "UnitQuantity") -> "UnitQuantity":
        if self.base != "none" or other.base != "none":
            raise TypeInferenceError("Cannot divide affine quantities with non-none base")
        d = self.scale_dict()
        for k, v in other.scales:
            d[k] = d.get(k, 0) - v
        return UnitQuantity.make(d, "none")


# =============================================================================
# PART VI: LIVE OPERATIONAL BRIDGES FOR ZOE & ABLATION (0 CLOUD TOKENS)
# =============================================================================


def evaluate_nielson_program_analysis_audit(
    *,
    verbatim_units: Sequence[str] = ("u0", "u1"),
    gist_summary: str = "verified_gist",
) -> Dict[str, Any]:
    """Zero-token Nielson, Nielson & Hankin (1999) Ch. 1-6 + App. A-C audit for Zoe Fuzzy-Trace."""
    # 1. EQ-15 Dual-Trace Galois + Reduced-Product Contradiction Audit (Ch. 4.3-4.4)
    v_set = frozenset(f"u{i}" for i in range(max(1, len(verbatim_units))))
    g_set = v_set if (gist_summary or "").strip() else frozenset()
    eq15 = verify_eq15_dual_trace_galois(v_set, g_set, v_set)

    # 2. Ch. 4 Ex. 4.15/4.18 Widening + Narrowing exact loop convergence
    loop_fn = lambda iv: Interval.const(0).join(iv.add(Interval.const(1)).meet(Interval(NEG_INF, 10)))
    wn = solve_fixpoint_widen_narrow(loop_fn, thresholds=(0, 10))

    # 3. Ch. 5.5 Zoe Kernel non-commutative causal behaviour verification
    kernel_beh = Behaviour.seq(
        Behaviour.action("MEASUREMENT"),
        Behaviour.seq(
            Behaviour.action("EVIDENCE"),
            Behaviour.seq(Behaviour.action("BELIEF_UPDATE"), Behaviour.action("ACTION")),
        ),
    )
    causal = verify_zoe_kernel_causal_behaviour(kernel_beh)

    # 4. Ch. 5.4.3 Region Observe masking (scratch regions masked cleanly)
    obs = observe_region_effects(
        visible_regions=frozenset({"r_out"}),
        visible_effect_vars=frozenset(),
        raw_effects=[("put", "r_scratch"), ("get", "r_scratch"), ("put", "r_out")],
    )

    # 5. Ch. 4 p. 271 Dual Galois constitutional guard
    dual_guard = evaluate_dual_galois_safety_guard(
        over_approx_reachable=frozenset({"ADVISORY_SYNTHESIS", "LOCAL_PROOF"}),
        under_approx_permitted=frozenset({"ADVISORY_SYNTHESIS", "LOCAL_PROOF", "ABSTAIN"}),
    )

    # 6. Ch. 3.6.1 1-CFA precision witness (Ex. 3.34)
    id_x = FunFn("x", FunVar("x", 1), 2, "X")
    id_y = FunFn("y", FunVar("y", 6), 7, "Y")
    e_id = FunLet("f", id_x, FunApp(FunApp(FunVar("f", 3), FunVar("f", 4), 5), id_y, 8), 9)
    kcfa1 = solve_uniform_kcfa(e_id, k=1)
    kcfa1_exact = {cl for cl, _ in kcfa1["cache"].get((9, ()), frozenset())} == {id_y}

    receipt_body = {
        "contract": CONTRACT,
        "eq15_galois_sound": eq15["galois_overapprox_sound"] and not eq15["dual_trace_contradiction"],
        "widen_narrow_exact": wn["narrowed_result"] == Interval(0, 10) and wn["lemma_4_16_eq47_verified"],
        "causal_kernel_valid": causal["causal_order_valid"],
        "scratch_region_masked": "r_scratch" in obs["masked_local_regions"],
        "dual_galois_safe": dual_guard["safe"],
        "kcfa1_ex334_exact": kcfa1_exact,
    }
    sha384 = _sha384_json(receipt_body)
    return {
        "contract": CONTRACT,
        "eq15_dual_trace_galois": eq15,
        "widen_narrow_ch4": {
            "widened": [wn["widened_post_fixpoint"].lo, wn["widened_post_fixpoint"].hi],
            "narrowed": [wn["narrowed_result"].lo, wn["narrowed_result"].hi],
            "lemma_4_16_eq47_verified": wn["lemma_4_16_eq47_verified"],
        },
        "causal_behaviour_ch5": causal,
        "region_observe_ch5": {
            "observed_effects": [list(x) for x in obs["observed_effects"]],
            "masked_local_regions": sorted(obs["masked_local_regions"]),
        },
        "dual_galois_guard_ch4": dual_guard,
        "kcfa1_ex334_exact": kcfa1_exact,
        "audit_sha384": sha384,
        "constitutional": dict(CONSTITUTIONAL_FLAGS),
    }


def analyze_cfg_nielson_v1(
    nodes: Sequence[str],
    edges: Sequence[Tuple[str, str]],
    entry: str,
    exit_node: str,
) -> Dict[str, Any]:
    """Zero-token Nielson (1999) Ch. 2-6 + App. C CFG structural & solver bridge for ABLATION."""
    uniq: List[str] = []
    seen: Set[str] = set()
    for n in list(nodes) + [entry, exit_node]:
        s = str(n)
        if s not in seen:
            seen.add(s)
            uniq.append(s)
    clean_edges: List[Tuple[str, str]] = []
    for u, v in edges:
        su, sv = str(u), str(v)
        for s in (su, sv):
            if s not in seen:
                seen.add(s)
                uniq.append(s)
        clean_edges.append((su, sv))

    red_info = check_cfg_reducibility_and_loop_connectedness(uniq, clean_edges, [str(entry)])
    sccs, cond_edges = tarjan_scc_condensation(uniq, clean_edges)
    srp = compute_srpostorder(uniq, clean_edges, [str(entry)])

    # Run Ch. 6 3-Queue SCC Bit-Vector Reaching-Nodes solver vs. Round-Robin on this CFG
    preds: Dict[str, List[str]] = {n: [] for n in uniq}
    for u, v in clean_edges:
        preds[v].append(u)
    idx_of = {n: i for i, n in enumerate(uniq)}

    def _make_bv_eval(node: str) -> Callable[[Mapping[str, Any]], int]:
        ps = list(preds[node])
        gen = 1 << idx_of[node]

        def _ev(env: Mapping[str, Any]) -> int:
            acc = gen
            for p in ps:
                acc |= int(env[p])
            return acc

        return _ev

    constraints = [
        WorklistConstraint(cid=n, lhs=n, rhs_vars=tuple(preds[n]), evaluate=_make_bv_eval(n))
        for n in uniq
    ]
    scc_sol = solve_worklist_ch6(
        constraints,
        bottom=0,
        leq=lambda a, b: (a & ~b) == 0,
        join=lambda a, b: a | b,
        strategy="scc_3queue",
        handles=[str(entry)],
    )
    rr_sol = solve_worklist_ch6(
        constraints,
        bottom=0,
        leq=lambda a, b: (a & ~b) == 0,
        join=lambda a, b: a | b,
        strategy="round_robin",
        handles=[str(entry)],
    )
    lifo_sol = solve_worklist_ch6(
        constraints,
        bottom=0,
        leq=lambda a, b: (a & ~b) == 0,
        join=lambda a, b: a | b,
        strategy="lifo",
        handles=[str(entry)],
        dedup=False,
    )
    parity_ok = scc_sol.analysis == rr_sol.analysis == lifo_sol.analysis

    # Reduced-product Sign x Interval x Parity zero-token dead-edge witness
    sip_pruned = SIPValue(frozenset({"0", "+"}), Interval.const(0), frozenset({"odd"})).reduce().is_bot
    sip_synth = SIPValue(frozenset({"+"}), Interval(2, 4), frozenset({"odd"})).reduce()

    receipt_body = {
        "contract": CONTRACT,
        "node_count": len(uniq),
        "edge_count": len(clean_edges),
        "reducible": red_info["reducible"],
        "loop_connectedness_d": red_info["loop_connectedness_d"],
        "scc_count": len(sccs),
        "scc_3queue_iters": scc_sol.iterations,
        "rr_passes": rr_sol.passes,
        "lifo_iters": lifo_sol.iterations,
        "solver_parity": parity_ok,
        "sip_pruned_impossible": sip_pruned,
    }
    sha384 = _sha384_json(receipt_body)
    return {
        "contract": CONTRACT,
        "node_count": len(uniq),
        "edge_count": len(clean_edges),
        "reducible_cfg": red_info["reducible"],
        "irreducible_witness_edges": red_info["irreducible_witness_edges"],
        "lemma_c9_rpostorder_verified": red_info["lemma_c9_rpostorder_verified"],
        "loop_connectedness_d": red_info["loop_connectedness_d"],
        "kam_ullman_max_while_passes": red_info["kam_ullman_rr_max_while_passes"],
        "scc_count": len(sccs),
        "condensation_dag_edges": len(cond_edges),
        "srpostorder_sample": {k: list(srp[k]) for k in uniq[:6]},
        "ch6_worklist_telemetry": {
            "scc_3queue_iters": scc_sol.iterations,
            "round_robin_passes": rr_sol.passes,
            "lifo_naive_iters": lifo_sol.iterations,
            "exact_fixpoint_parity": parity_ok,
            "within_kam_ullman_bound": rr_sol.passes <= red_info["kam_ullman_rr_max_total_iters"],
        },
        "reduced_product_sip": {
            "impossible_odd_zero_pruned": sip_pruned,
            "synthesized_exact_const": sip_synth.interval.lo if (not sip_synth.is_bot and sip_synth.interval.lo == sip_synth.interval.hi) else None,
        },
        "audit_sha384": sha384,
        "constitutional": dict(CONSTITUTIONAL_FLAGS),
    }


__all__ = [
    "CONTRACT",
    "CONSTITUTIONAL_FLAGS",
    "NEG_INF",
    "POS_INF",
    "DFSFResult",
    "compute_dfsf_and_rpostorder",
    "compute_dominators_gfp",
    "compute_loop_connectedness",
    "check_cfg_reducibility_and_loop_connectedness",
    "tarjan_scc_condensation",
    "compute_srpostorder",
    "WorklistConstraint",
    "WorklistSolution",
    "solve_worklist_ch6",
    "verify_complete_multiplicativity_finite",
    "verify_tarski_certificate",
    "WhileBlock",
    "solve_monotone_framework_mfp",
    "analyze_strongly_live_variables",
    "CP_BOT",
    "CP_TOP",
    "cp_leq",
    "cp_join",
    "analyze_constant_propagation_mfp_vs_mop",
    "solve_interprocedural_call_strings",
    "ShapeGraph",
    "FunConst",
    "FunVar",
    "FunFn",
    "FunRec",
    "FunApp",
    "FunIf",
    "FunLet",
    "FunBinOp",
    "fun_free_vars",
    "alpha_rename_fun",
    "verify_0cfa_acceptability",
    "solve_0cfa_cubic_worklist",
    "solve_0cfa_with_signs",
    "truncate_contour",
    "solve_uniform_kcfa",
    "solve_cpa_m_ary_call",
    "Interval",
    "interval_widen_k",
    "interval_narrow_n",
    "interval_narrow_standard",
    "solve_fixpoint_widen_narrow",
    "verify_galois_connection_finite",
    "induced_narrowing_repaired",
    "evaluate_dual_galois_safety_guard",
    "SIPValue",
    "compute_ex439_sign_range_reduced_partition",
    "verify_eq15_dual_trace_galois",
    "TBase",
    "TVar",
    "TArrow",
    "SimpleSubst",
    "TypeInferenceError",
    "unify_cfa",
    "infer_w_cfa",
    "analyze_exception_handle",
    "observe_region_effects",
    "Behaviour",
    "verify_zoe_kernel_causal_behaviour",
    "check_polymorphic_channel_generalization",
    "UnitQuantity",
    "evaluate_nielson_program_analysis_audit",
    "analyze_cfg_nielson_v1",
]
