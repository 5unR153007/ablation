"""IBM i OPM CL PCO/SEPT call-target metadata and annotation helpers.

Maps observed Process Communication Object (PCO) System Entry Point Table
(SEPT) indices in OPM CL programs to grounded CL runtime roles derived from
ODT argument lists, embedded CL source tables, and IBM Program Object
Specification / SC41-8226-02 semantics. Exact QSYS program names are never
invented when primary IBM SEPT documentation is unavailable.
"""

from __future__ import annotations

# Grounded from 02-QZRDPDSPCL.bin and 04-QZRDPEXTCL.bin ODT layouts and
# section-3 CL source statements; IBM reserves internal QINSEPT indices.
CL_SEPT_ENTRIES: dict[int, dict[str, object]] = {
    277: {
        "api_name": None,
        "cl_runtime_role": "CL compiled command execution / variable-exchange runtime",
        "confidence": "unverified",
        "provenance": "inferred_from_odt_and_cl_source",
        "evidence": (
            "Invoked via CALLX with ODT space_pointer into command/constant space "
            "for RTVOBJD (QZRDPDSPCL insn 26) and OVRDBF (QZRDPDSPCL insn 45, "
            "QZRDPEXTCL insn 23) with 39-byte 3x10-char exchange buffer."
        ),
    },
    312: {
        "api_name": None,
        "cl_runtime_role": "CL dynamic CALL PGM(...) runtime dispatcher",
        "confidence": "unverified",
        "provenance": "inferred_from_odt_and_cl_source",
        "evidence": (
            "Invoked via CALLX for CALL PGM(QZRDPDSP) PARM(&NAME &RLIB) "
            "(QZRDPDSPCL insn 56) and CALL PGM(QZRDPEXT) PARM(&FLIST &OPTION "
            "&ELIB &REPLACE) (QZRDPEXTCL insn 36) with 368-byte call block "
            "referencing a 99-element space_pointer argument array."
        ),
    },
    313: {
        "api_name": None,
        "cl_runtime_role": "CL program normal-exit / epilogue cleanup",
        "confidence": "unverified",
        "provenance": "inferred_from_odt_and_cl_source",
        "evidence": (
            "Invoked via CALLX immediately prior to END (ENDPGM) in both "
            "QZRDPDSPCL (insn 77) and QZRDPEXTCL (insn 48), passing the "
            "182-byte CL invocation control block."
        ),
    },
    314: {
        "api_name": None,
        "cl_runtime_role": "CL invocation-exit handler (SETIEXIT target)",
        "confidence": "unverified",
        "provenance": "inferred_from_odt_and_cl_source",
        "evidence": (
            "Loaded from PCO_SEPT[314] via CPYBWP (insn 2) and registered via "
            "SETIEXIT (insn 3) in both QZRDPDSPCL and QZRDPEXTCL with the "
            "182-byte CL invocation control block."
        ),
    },
    316: {
        "api_name": None,
        "cl_runtime_role": "CL program prologue / control-block initialization",
        "confidence": "unverified",
        "provenance": "inferred_from_odt_and_cl_source",
        "evidence": (
            "First CALLX in both QZRDPDSPCL (insn 4) and QZRDPEXTCL (insn 4), "
            "passing the 182-byte CL invocation control block containing "
            "initialized space/system pointer slots."
        ),
    },
    334: {
        "api_name": None,
        "cl_runtime_role": "CL unhandled-exception / CPF9999 function-check handler",
        "confidence": "unverified",
        "provenance": "inferred_from_odt_and_cl_source",
        "evidence": (
            "Invoked via CALLX on the CPF9999 monitor branch in QZRDPDSPCL "
            "(insn 72) and QZRDPEXTCL (insn 43), passing the 72-byte exception "
            "block holding statement index and 6-char sequence number."
        ),
    },
}


def is_pco_sept_subscript(
    operand: dict,
    odt_by_index: dict[int, dict],
    pco_base_pointers: set[int] | None = None,
) -> int | None:
    """Return the integer SEPT index if operand is SUBSCRIPT(PCO_SEPT, imm), else None."""
    if operand.get("kind") != "subscript":
        return None
    sub = operand.get("subscript")
    if not isinstance(sub, dict) or sub.get("kind") != "immediate":
        return None
    base_entry = odt_by_index.get(operand.get("base_index"))
    if not base_entry or base_entry.get("kind") != "pointer":
        return None
    if base_entry.get("pointer_type") != "system_pointer" or base_entry.get("addressability") != "based":
        return None
    ptr_idx = base_entry.get("base_odt")
    if pco_base_pointers is not None and ptr_idx in pco_base_pointers:
        return int(sub["value"])
    ptr_entry = odt_by_index.get(ptr_idx)
    if not ptr_entry or ptr_entry.get("kind") != "pointer":
        return None
    if ptr_entry.get("pointer_type") != "system_pointer":
        return None
    if ptr_entry.get("addressability") == "based_pco":
        return int(sub["value"])
    if _traces_to_based_pco(odt_by_index, ptr_idx):
        return int(sub["value"])
    # Standalone fallback when no stream tracking is active: direct_automatic
    # system_pointer in a program with a based_pco pointer entry.
    if pco_base_pointers is None and ptr_entry.get("addressability") == "direct_automatic":
        for candidate in odt_by_index.values():
            if candidate.get("kind") == "pointer" and candidate.get("addressability") == "based_pco":
                return int(sub["value"])
    return None


def _traces_to_based_pco(odt_by_index: dict[int, dict], start_idx: int | None) -> bool:
    """Walk base_odt links (bounded) to see if a pointer derives from based_pco."""
    seen: set[int] = set()
    cur_idx = start_idx
    while cur_idx is not None and cur_idx not in seen and len(seen) < 16:
        seen.add(cur_idx)
        entry = odt_by_index.get(cur_idx)
        if not entry or entry.get("kind") != "pointer":
            return False
        if entry.get("addressability") == "based_pco":
            return True
        cur_idx = entry.get("base_odt")
    return False


def resolve_sept_entry(index: int, verified_table: dict[int, dict] | None = None) -> dict[str, object]:
    """Resolve a PCO/SEPT index additively with provenance and confidence."""
    if verified_table and index in verified_table:
        rec = dict(verified_table[index])
        rec.setdefault("sept_index", index)
        rec.setdefault("sept_hex", f"0x{index:04x}")
        rec.setdefault("confidence", "verified")
        return rec
    known = CL_SEPT_ENTRIES.get(index)
    if known is not None:
        return {
            "sept_index": index,
            "sept_hex": f"0x{index:04x}",
            "api_name": known["api_name"],
            "cl_runtime_role": known["cl_runtime_role"],
            "confidence": known["confidence"],
            "provenance": known["provenance"],
            "evidence": known["evidence"],
        }
    return {
        "sept_index": index,
        "sept_hex": f"0x{index:04x}",
        "api_name": None,
        "cl_runtime_role": None,
        "confidence": "unverified",
        "provenance": "unmapped_sept_index",
        "evidence": "No primary IBM reference or local corpus role mapped for this SEPT index.",
    }
