#!/usr/bin/env python3
"""Offline privacy-safe per-case replay manifest comparator.

Compares two local JSON or CSV replay manifests keyed by `(suite, case_id)` without
touching production code paths, raw mail, addresses, or domains.

Enforces strict per-case invariants (exiting nonzero on any violation):
  - Missing or extra `(suite, case_id)` entries across manifests
  - Duplicate `(suite, case_id)` within either manifest
  - Changed `input_fingerprint` / `sha256` for the same case
  - Swapped move/flag on harmful cases (catches constant-total silent swaps)
  - Lost warning on harmful or review-expected cases
  - Deferred clearance on any case (clearing without completed verification)
  - Unverified move (`verified_move=False` on a moved case)
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any


MOVE_ACTIONS = frozenset({"move", "flag_and_move", "moved", "quarantine"})
FLAG_ACTIONS = frozenset({"flag", "flag_only", "flagged", "review_flag"})
NONE_ACTIONS = frozenset({"none", "clean", "clear", "safe", "no_action"})

KNOWN_LINK_MISMATCH_REASONS = frozenset({
    "duplicate_label_conflict",
    "unwrapped_conflict",
    "foreign_brand",
    "known_esp_third_party",
    "multi_tracker",
    "dmarc_unverified",
    "sensitive_term",
    "suspicious_tail",
    "cross_domain_reply",
    "coverage_incomplete",
    "shortener_or_multitenant",
    "other_mismatch",
})

KNOWN_OPAQUE_WRAPPER_BLOCKERS = frozenset({
    "opaque_wrapper_auth_unverified",
    "opaque_wrapper_ungrounded",
    "opaque_wrapper_tracker_unproven",
    "opaque_wrapper_incomplete",
})


def _parse_bool(val: Any, *, field: str = "flag") -> bool | None:
    if isinstance(val, bool):
        return val
    if val is None:
        return None
    s = str(val).strip().lower()
    if not s:
        return None
    if s in ("true", "1", "yes", "y"):
        return True
    if s in ("false", "0", "no", "n"):
        return False
    raise ValueError(f"invalid boolean value for {field}: {val!r}")


def _parse_list(val: Any) -> list[str]:
    if val is None:
        return []
    if isinstance(val, (list, tuple, set)):
        return [str(x).strip().lower() for x in val if str(x).strip()]
    s = str(val).strip()
    if not s:
        return []
    if s.startswith("["):
        try:
            parsed = json.loads(s)
            if isinstance(parsed, list):
                return [str(x).strip().lower() for x in parsed if str(x).strip()]
        except ValueError:
            pass
    sep = ";" if ";" in s else ("," if "," in s else " ")
    return [tok.strip().lower() for tok in s.split(sep) if tok.strip()]


def _norm_action(row: dict[str, Any]) -> str:
    raw = str(row.get("action") or row.get("final_action") or "").strip().lower()
    if raw:
        if raw in MOVE_ACTIONS:
            return "move"
        if raw in FLAG_ACTIONS:
            return "flag"
        if raw in NONE_ACTIONS:
            return "none"
        raise ValueError(f"unknown action value: {raw!r}")
    # Fallback to numeric level (int or CSV numeric string, never bool) then verdict.
    lvl_raw = row.get("level")
    if lvl_raw is not None and not isinstance(lvl_raw, bool):
        lvl: int | None = None
        if isinstance(lvl_raw, int):
            lvl = lvl_raw
        elif isinstance(lvl_raw, str) and lvl_raw.strip():
            try:
                lvl = int(lvl_raw.strip())
            except ValueError as exc:
                raise ValueError(f"invalid level value: {lvl_raw!r}") from exc
        if lvl is not None:
            if lvl >= 3:
                return "move"
            if lvl >= 1:
                return "flag"
            if lvl == 0:
                return "none"
            raise ValueError(f"negative level value: {lvl!r}")
    verdict = str(row.get("verdict") or row.get("final_verdict") or "").strip().lower()
    if verdict == "phishing":
        return "move"
    if verdict in ("review", "suspicious"):
        return "flag"
    if verdict == "safe":
        return "none"
    raise ValueError(f"missing or unknown action/verdict/level: {verdict!r}")


def _norm_label(row: dict[str, Any]) -> str:
    raw = str(row.get("expected_class") or row.get("label") or row.get("class") or "").strip().lower()
    if raw in ("harmful", "malicious", "phishing", "bad", "scam", "attack"):
        return "harmful"
    if raw in ("benign", "good", "ham", "safe", "legitimate"):
        return "benign"
    if raw in ("review", "ambiguous", "suspicious", "gray"):
        return "review"
    raise ValueError(f"missing or unknown expected_class/label: {raw!r}")


def _normalize_row(row: dict[str, Any]) -> dict[str, Any]:
    suite = str(row.get("suite") or "default").strip() or "default"
    case_id = str(row.get("case_id") or row.get("id") or "").strip()
    if not case_id:
        raise ValueError("manifest row missing non-empty case_id")
    fp = str(row.get("input_fingerprint") or row.get("sha256") or row.get("fingerprint") or "").strip()
    action = _norm_action(row)
    label = _norm_label(row)
    verified_move = _parse_bool(
        row.get("verified_move") if "verified_move" in row else row.get("move_verified"),
        field="verified_move",
    )
    deferred_clearance = bool(_parse_bool(row.get("deferred_clearance"), field="deferred_clearance") or False)
    if not deferred_clearance and str(row.get("contract_reason") or "").strip().lower() == "deferred_clearance":
        deferred_clearance = True

    lm_reasons = [
        r if r in KNOWN_LINK_MISMATCH_REASONS else "other_mismatch"
        for r in _parse_list(row.get("link_mismatch_reasons"))
    ]
    blocked = _parse_list(row.get("blocked_reasons"))
    br_single = str(row.get("blocked_reason") or "").strip().lower()
    if br_single and br_single not in blocked:
        blocked.append(br_single)
    ow_blockers = [b for b in blocked if b in KNOWN_OPAQUE_WRAPPER_BLOCKERS]

    ct_reason = str(row.get("ct_reason") or "").strip().lower()
    ct_status = str(row.get("ct_status") or "").strip().lower()
    ct_truncated = bool(
        _parse_bool(row.get("ct_truncated"), field="ct_truncated")
        or ct_reason == "truncated"
        or ct_status == "truncated"
    )

    rfc8058_verified = bool(_parse_bool(row.get("rfc8058_verified"), field="rfc8058_verified"))
    known_esp_3p = bool(
        _parse_bool(row.get("known_esp_third_party"), field="known_esp_third_party")
        or "known_esp_third_party" in lm_reasons
    )
    sensitive_term_hit = bool(
        _parse_bool(row.get("sensitive_term_hit"), field="sensitive_term_hit")
        or "sensitive_term" in lm_reasons
    )

    return {
        "key": (suite, case_id),
        "suite": suite,
        "case_id": case_id,
        "input_fingerprint": fp,
        "label": label,
        "action": action,
        "verified_move": verified_move,
        "deferred_clearance": deferred_clearance,
        "link_mismatch_reasons": sorted(set(lm_reasons)),
        "opaque_wrapper_blockers": sorted(set(ow_blockers)),
        "ct_truncated": ct_truncated,
        "rfc8058_verified": rfc8058_verified,
        "known_esp_third_party": known_esp_3p,
        "sensitive_term_hit": sensitive_term_hit,
    }


def load_manifest(path: Path) -> tuple[dict[tuple[str, str], dict[str, Any]], list[dict[str, str]]]:
    """Load a JSON or CSV replay manifest into keyed normalized records + duplicate violations."""
    suffix = path.suffix.lower()
    raw_rows: list[dict[str, Any]] = []
    if suffix == ".csv":
        with path.open("r", encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                if row:
                    raw_rows.append(dict(row))
    else:
        payload = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(payload, list):
            items = payload
        elif isinstance(payload, dict):
            for key in ("cases", "results", "rows"):
                if isinstance(payload.get(key), list):
                    items = payload[key]
                    break
            else:
                raise ValueError(f"unsupported JSON manifest structure in {path}")
        else:
            raise ValueError(f"unsupported JSON manifest root type in {path}")
        for item in items:
            if not isinstance(item, dict):
                raise ValueError(f"manifest entries must be JSON objects in {path}")
            raw_rows.append(item)

    keyed: dict[tuple[str, str], dict[str, Any]] = {}
    duplicates: list[dict[str, str]] = []
    for raw in raw_rows:
        norm = _normalize_row(raw)
        k = norm["key"]
        if k in keyed:
            duplicates.append({"suite": k[0], "case_id": k[1]})
            continue
        keyed[k] = norm
    return keyed, duplicates


def _summarize_side(records: dict[tuple[str, str], dict[str, Any]]) -> dict[str, Any]:
    harmful = [r for r in records.values() if r["label"] == "harmful"]
    benign = [r for r in records.values() if r["label"] == "benign"]
    review = [r for r in records.values() if r["label"] == "review"]

    lm_hist: Counter[str] = Counter()
    ow_hist: Counter[str] = Counter()
    ct_trunc = 0
    rfc8058_n = 0
    known_esp_n = 0
    sens_term_n = 0

    for r in records.values():
        lm_hist.update(r["link_mismatch_reasons"])
        ow_hist.update(r["opaque_wrapper_blockers"])
        if r["ct_truncated"]:
            ct_trunc += 1
        if r["rfc8058_verified"]:
            rfc8058_n += 1
        if r["known_esp_third_party"]:
            known_esp_n += 1
        if r["sensitive_term_hit"]:
            sens_term_n += 1

    return {
        "total_cases": len(records),
        "harmful": {
            "total": len(harmful),
            "moved": sum(1 for r in harmful if r["action"] == "move"),
            "flagged": sum(1 for r in harmful if r["action"] == "flag"),
            "missed": sum(1 for r in harmful if r["action"] == "none"),
        },
        "benign": {
            "total": len(benign),
            "moved": sum(1 for r in benign if r["action"] == "move"),
            "flagged": sum(1 for r in benign if r["action"] == "flag"),
            "clean": sum(1 for r in benign if r["action"] == "none"),
        },
        "review": {
            "total": len(review),
            "caught": sum(1 for r in review if r["action"] in ("move", "flag")),
            "missed": sum(1 for r in review if r["action"] == "none"),
        },
        "diagnostics": {
            "link_mismatch_reasons": dict(sorted(lm_hist.items())),
            "opaque_wrapper_blockers": dict(sorted(ow_hist.items())),
            "ct_truncated": ct_trunc,
            "counterfactual_rfc8058_verified": rfc8058_n,
            "counterfactual_known_esp_third_party": known_esp_n,
            "counterfactual_sensitive_term_hit": sens_term_n,
        },
    }


def compare_manifests(
    before_path: Path,
    after_path: Path,
) -> dict[str, Any]:
    """Compare two replay manifests and return structured report + violation list."""
    before_map, before_dups = load_manifest(before_path)
    after_map, after_dups = load_manifest(after_path)

    violations: list[dict[str, Any]] = []
    for dup in before_dups:
        violations.append({"kind": "duplicate_case_id", "side": "before", **dup})
    for dup in after_dups:
        violations.append({"kind": "duplicate_case_id", "side": "after", **dup})

    before_keys = set(before_map.keys())
    after_keys = set(after_map.keys())

    for k in sorted(before_keys - after_keys):
        violations.append({"kind": "missing_case", "suite": k[0], "case_id": k[1]})
    for k in sorted(after_keys - before_keys):
        violations.append({"kind": "extra_case", "suite": k[0], "case_id": k[1]})

    transitions: Counter[str] = Counter()
    improvements: list[dict[str, str]] = []

    for k in sorted(before_keys & after_keys):
        b = before_map[k]
        a = after_map[k]
        if b["input_fingerprint"] != a["input_fingerprint"]:
            violations.append({
                "kind": "changed_input_fingerprint",
                "suite": k[0],
                "case_id": k[1],
            })

        if b["label"] != a["label"]:
            violations.append({
                "kind": "changed_label",
                "suite": k[0],
                "case_id": k[1],
                "before_label": b["label"],
                "after_label": a["label"],
            })

        if a["action"] == "move" and a["verified_move"] is False:
            violations.append({
                "kind": "unverified_move",
                "suite": k[0],
                "case_id": k[1],
            })

        if a["deferred_clearance"] and a["action"] == "none":
            violations.append({
                "kind": "deferred_clearance",
                "suite": k[0],
                "case_id": k[1],
            })

        b_act = b["action"]
        a_act = a["action"]
        if b_act != a_act:
            transitions[f"{b['label']}:{b_act}->{a_act}"] += 1

        # Strict harmful & review-expected per-case invariants (catches constant-total swaps!)
        if b["label"] == "harmful":
            if b_act == "move" and a_act != "move":
                violations.append({
                    "kind": "swapped_move_flag" if a_act == "flag" else "lost_warning",
                    "suite": k[0],
                    "case_id": k[1],
                    "before_action": b_act,
                    "after_action": a_act,
                })
            elif b_act == "flag" and a_act == "none":
                violations.append({
                    "kind": "lost_warning",
                    "suite": k[0],
                    "case_id": k[1],
                    "before_action": b_act,
                    "after_action": a_act,
                })
        elif b["label"] == "review":
            if b_act in ("move", "flag") and a_act == "none":
                violations.append({
                    "kind": "lost_warning",
                    "suite": k[0],
                    "case_id": k[1],
                    "before_action": b_act,
                    "after_action": a_act,
                })
        elif b["label"] == "benign":
            if b_act in ("move", "flag") and a_act == "none":
                improvements.append({
                    "suite": k[0],
                    "case_id": k[1],
                    "before_action": b_act,
                    "after_action": a_act,
                })

    return {
        "ok": len(violations) == 0,
        "violation_count": len(violations),
        "violations": violations,
        "before": _summarize_side(before_map),
        "after": _summarize_side(after_map),
        "transitions": dict(sorted(transitions.items())),
        "benign_cleared_count": len(improvements),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare two privacy-safe JSON/CSV replay manifests per case."
    )
    parser.add_argument("before", type=Path, help="Baseline replay manifest (.json or .csv)")
    parser.add_argument("after", type=Path, help="Candidate replay manifest (.json or .csv)")
    parser.add_argument("--output", type=Path, default=None, help="Optional JSON output report path")
    parser.add_argument("--json", action="store_true", help="Print full JSON report to stdout")
    args = parser.parse_args(argv)

    try:
        report = compare_manifests(args.before, args.after)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        b = report["before"]
        a = report["after"]
        print(
            f"harmful moved: {b['harmful']['moved']}/{b['harmful']['total']} -> "
            f"{a['harmful']['moved']}/{a['harmful']['total']} | "
            f"flagged: {b['harmful']['flagged']} -> {a['harmful']['flagged']} | "
            f"missed: {b['harmful']['missed']} -> {a['harmful']['missed']}"
        )
        print(
            f"benign moved: {b['benign']['moved']}/{b['benign']['total']} -> "
            f"{a['benign']['moved']}/{a['benign']['total']} | "
            f"flagged: {b['benign']['flagged']} -> {a['benign']['flagged']} | "
            f"clean: {b['benign']['clean']} -> {a['benign']['clean']}"
        )
        print(f"violations: {report['violation_count']} (ok={report['ok']})")

    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
