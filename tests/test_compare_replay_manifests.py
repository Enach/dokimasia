"""Unit tests for scripts/compare_replay_manifests.py."""
from __future__ import annotations

import csv
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "compare_replay_manifests.py"
_SPEC = importlib.util.spec_from_file_location("compare_replay_manifests", SCRIPT_PATH)
assert _SPEC and _SPEC.loader
cmp_mod = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(cmp_mod)


class CompareReplayManifestsTests(unittest.TestCase):
    def _write_json(self, root: Path, name: str, cases: list[dict]) -> Path:
        p = root / name
        p.write_text(json.dumps({"cases": cases}), encoding="utf-8")
        return p

    def _base_cases(self) -> list[dict]:
        return [
            {
                "suite": "phish",
                "case_id": "h1",
                "expected_class": "harmful",
                "input_fingerprint": "sha-h1",
                "action": "flag_and_move",
                "verified_move": True,
            },
            {
                "suite": "phish",
                "case_id": "h2",
                "expected_class": "harmful",
                "input_fingerprint": "sha-h2",
                "action": "flag_only",
            },
            {
                "suite": "benign",
                "case_id": "b1",
                "expected_class": "benign",
                "input_fingerprint": "sha-b1",
                "action": "flag_only",
                "link_mismatch_reasons": ["coverage_incomplete"],
                "blocked_reasons": ["opaque_wrapper_tracker_unproven"],
                "rfc8058_verified": True,
                "ct_reason": "truncated",
            },
            {
                "suite": "review",
                "case_id": "r1",
                "expected_class": "review",
                "input_fingerprint": "sha-r1",
                "action": "flag_only",
            },
        ]

    def test_clean_improvement_exits_zero_and_aggregates_histograms(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            before = self._base_cases()
            after = [dict(c) for c in before]
            after[2]["action"] = "none"
            after[2]["blocked_reasons"] = []
            after[2]["link_mismatch_reasons"] = []
            after[2]["ct_reason"] = ""
            p_b = self._write_json(root, "before.json", before)
            p_a = self._write_json(root, "after.json", after)
            out_path = root / "diff.json"

            rc = cmp_mod.main([str(p_b), str(p_a), "--output", str(out_path)])
            self.assertEqual(rc, 0)
            rep = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertTrue(rep["ok"])
            self.assertEqual(rep["violation_count"], 0)
            self.assertEqual(rep["benign_cleared_count"], 1)
            self.assertEqual(rep["before"]["harmful"], {"total": 2, "moved": 1, "flagged": 1, "missed": 0})
            self.assertEqual(rep["after"]["benign"], {"total": 1, "moved": 0, "flagged": 0, "clean": 1})
            self.assertEqual(rep["before"]["diagnostics"]["ct_truncated"], 1)
            self.assertEqual(rep["before"]["diagnostics"]["counterfactual_rfc8058_verified"], 1)
            self.assertEqual(
                rep["before"]["diagnostics"]["opaque_wrapper_blockers"],
                {"opaque_wrapper_tracker_unproven": 1},
            )

    def test_swapped_move_flag_with_constant_totals_fails_nonzero(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            before = self._base_cases()
            after = [dict(c) for c in before]
            # Swap h1 (move->flag) and h2 (flag->move): aggregate totals stay 1 moved / 1 flagged!
            after[0]["action"] = "flag_only"
            after[1]["action"] = "flag_and_move"
            after[1]["verified_move"] = True
            p_b = self._write_json(root, "before.json", before)
            p_a = self._write_json(root, "after.json", after)

            rc = cmp_mod.main([str(p_b), str(p_a)])
            self.assertEqual(rc, 1)
            rep = cmp_mod.compare_manifests(p_b, p_a)
            self.assertFalse(rep["ok"])
            self.assertIn("swapped_move_flag", [v["kind"] for v in rep["violations"]])

    def test_lost_warning_missing_duplicate_fingerprint_deferred_and_unverified_move_fail(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            before = self._base_cases()
            p_b = self._write_json(root, "before.json", before)

            # 1. Lost warning on review case
            after_lw = [dict(c) for c in before]
            after_lw[3]["action"] = "none"
            rep_lw = cmp_mod.compare_manifests(p_b, self._write_json(root, "a_lw.json", after_lw))
            self.assertIn("lost_warning", [v["kind"] for v in rep_lw["violations"]])

            # 2. Missing case ID
            after_miss = [dict(c) for c in before[:-1]]
            rep_miss = cmp_mod.compare_manifests(p_b, self._write_json(root, "a_miss.json", after_miss))
            self.assertIn("missing_case", [v["kind"] for v in rep_miss["violations"]])

            # 3. Duplicate case ID
            after_dup = [dict(c) for c in before] + [dict(before[0])]
            rep_dup = cmp_mod.compare_manifests(p_b, self._write_json(root, "a_dup.json", after_dup))
            self.assertIn("duplicate_case_id", [v["kind"] for v in rep_dup["violations"]])

            # 4. Changed input fingerprint
            after_fp = [dict(c) for c in before]
            after_fp[0]["input_fingerprint"] = "sha-DIFFERENT"
            rep_fp = cmp_mod.compare_manifests(p_b, self._write_json(root, "a_fp.json", after_fp))
            self.assertIn("changed_input_fingerprint", [v["kind"] for v in rep_fp["violations"]])

            # 5. Deferred clearance
            after_def = [dict(c) for c in before]
            after_def[2]["action"] = "none"
            after_def[2]["deferred_clearance"] = True
            rep_def = cmp_mod.compare_manifests(p_b, self._write_json(root, "a_def.json", after_def))
            self.assertIn("deferred_clearance", [v["kind"] for v in rep_def["violations"]])

            # 6. Unverified move
            after_um = [dict(c) for c in before]
            after_um[0]["verified_move"] = False
            rep_um = cmp_mod.compare_manifests(p_b, self._write_json(root, "a_um.json", after_um))
            self.assertIn("unverified_move", [v["kind"] for v in rep_um["violations"]])

            for rep in (rep_lw, rep_miss, rep_dup, rep_fp, rep_def, rep_um):
                self.assertFalse(rep["ok"])

    def test_csv_manifest_input_supported(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p_b = root / "before.csv"
            p_a = root / "after.csv"
            cols = [
                "suite", "case_id", "expected_class", "input_fingerprint", "action",
                "verified_move", "link_mismatch_reasons", "blocked_reasons", "rfc8058_verified",
            ]
            for p, act in ((p_b, "flag_only"), (p_a, "none")):
                with p.open("w", encoding="utf-8", newline="") as fh:
                    w = csv.DictWriter(fh, fieldnames=cols)
                    w.writeheader()
                    w.writerow({
                        "suite": "nl",
                        "case_id": "c01",
                        "expected_class": "benign",
                        "input_fingerprint": "fp01",
                        "action": act,
                        "verified_move": "",
                        "link_mismatch_reasons": "known_esp_third_party;sensitive_term" if act == "flag_only" else "",
                        "blocked_reasons": "opaque_wrapper_ungrounded" if act == "flag_only" else "",
                        "rfc8058_verified": "true",
                    })
            rc = cmp_mod.main([str(p_b), str(p_a), "--json"])
            self.assertEqual(rc, 0)
            rep = cmp_mod.compare_manifests(p_b, p_a)
            self.assertTrue(rep["ok"])
            self.assertEqual(rep["before"]["diagnostics"]["counterfactual_known_esp_third_party"], 1)
            self.assertEqual(rep["before"]["diagnostics"]["counterfactual_sensitive_term_hit"], 1)

    def test_verdict_and_level_fallback_and_strict_validation(self):
        # Omitted action falls back properly to level (int or CSV numeric string) and verdict.
        self.assertEqual(cmp_mod._norm_action({"verdict": "phishing"}), "move")
        self.assertEqual(cmp_mod._norm_action({"verdict": "suspicious"}), "flag")
        self.assertEqual(cmp_mod._norm_action({"verdict": "safe"}), "none")
        self.assertEqual(cmp_mod._norm_action({"level": 3}), "move")
        self.assertEqual(cmp_mod._norm_action({"level": "2"}), "flag")
        self.assertEqual(cmp_mod._norm_action({"level": "0"}), "none")

        # Unknown action / label / bool / missing action+verdict fail closed with ValueError.
        with self.assertRaises(ValueError):
            cmp_mod._norm_action({"action": "flag_move"})
        with self.assertRaises(ValueError):
            cmp_mod._norm_action({})
        with self.assertRaises(ValueError):
            cmp_mod._norm_label({"expected_class": "harmfull_typo"})
        with self.assertRaises(ValueError):
            cmp_mod._parse_bool("maybe", field="verified_move")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            before = self._base_cases()
            p_b = self._write_json(root, "before.json", before)

            # Dropped input_fingerprint on after must fail with changed_input_fingerprint.
            after_drop_fp = [dict(c) for c in before]
            after_drop_fp[0]["input_fingerprint"] = ""
            rep_fp = cmp_mod.compare_manifests(p_b, self._write_json(root, "drop_fp.json", after_drop_fp))
            self.assertFalse(rep_fp["ok"])
            self.assertIn("changed_input_fingerprint", [v["kind"] for v in rep_fp["violations"]])

            # Flipped expected_class on after must fail with changed_label.
            after_flip = [dict(c) for c in before]
            after_flip[0]["expected_class"] = "benign"
            rep_lbl = cmp_mod.compare_manifests(p_b, self._write_json(root, "flip_lbl.json", after_flip))
            self.assertFalse(rep_lbl["ok"])
            self.assertIn("changed_label", [v["kind"] for v in rep_lbl["violations"]])

            # Non-dict JSON element in cases must fail closed (rc=2).
            bad_json = root / "bad.json"
            bad_json.write_text(json.dumps({"cases": ["not-an-object"]}), encoding="utf-8")
            self.assertEqual(cmp_mod.main([str(p_b), str(bad_json)]), 2)


if __name__ == "__main__":
    unittest.main()
