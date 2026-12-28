"""Unit tests for the unified offline precision/recall harness and --no-pg runner mode."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import compare_replay_manifests as crm
import eval_precision_recall as epr
import test_disposable_pg as dpg
from tests.field_archetype_fixtures import field_archetype_cases


class FieldArchetypeFixturesTest(unittest.TestCase):
    def test_covers_all_required_field_failure_groups(self):
        cases = field_archetype_cases()
        ids = [c.id for c in cases]
        self.assertEqual(len(ids), len(set(ids)), "duplicate field archetype case IDs")
        groups = {c.group for c in cases}
        expected = {
            "intake_headers",
            "newsletter_links",
            "bounce_extortion",
            "passive_intel_outage",
            "payment_auth",
            "coverage_confidence",
        }
        self.assertTrue(expected.issubset(groups), f"missing groups: {expected - groups}")
        # Every group must have at least one harmful case and at least one non-harmful control.
        for grp in expected:
            grp_cases = [c for c in cases if c.group == grp]
            self.assertTrue(any(c.label == "harmful" for c in grp_cases), f"{grp} missing harmful control")
            self.assertTrue(any(c.label in ("benign", "review") for c in grp_cases), f"{grp} missing benign/review control")

    def test_field_archetypes_evaluate_cleanly_without_invariant_failures(self):
        rows, failures = epr._eval_field_archetypes()
        self.assertEqual(failures, [])
        self.assertEqual(len(rows), len(field_archetype_cases()))
        # Zero harmful cases may be silently dropped to action == "none".
        missed_harmful = [r["case_id"] for r in rows if r["label"] == "harmful" and r["action"] == "none"]
        self.assertEqual(missed_harmful, [])
        # Zero benign outage controls may be falsely upgraded to move.
        outage_moved = [
            r["case_id"] for r in rows
            if r["group"] == "passive_intel_outage" and r["label"] == "benign" and r["action"] == "move"
        ]
        self.assertEqual(outage_moved, [])


class EvalPrecisionRecallTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = epr.run_all()

    def test_unified_eval_passes_all_invariants_and_baseline(self):
        self.assertEqual(self.report["summary"]["invariant_failures"], [])
        self.assertEqual(self.report["summary"]["harmful"]["missed"], 0)
        baseline = ROOT / "tests/fixtures/eval_baseline_manifest.json"
        self.assertTrue(baseline.is_file(), "committed eval_baseline_manifest.json must exist")
        with tempfile.TemporaryDirectory() as tmp:
            cand = Path(tmp) / "candidate.json"
            cand.write_text(json.dumps(self.report, sort_keys=True), encoding="utf-8")
            diff = crm.compare_manifests(baseline, cand)
        self.assertTrue(diff["ok"], f"baseline drift detected: {diff['violations'][:5]}")

    def test_baseline_comparator_catches_harmful_downgrade_and_silent_swap(self):
        with tempfile.TemporaryDirectory() as tmp:
            base_p = Path(tmp) / "base.json"
            cand_p = Path(tmp) / "cand.json"
            base_p.write_text(json.dumps(self.report, sort_keys=True), encoding="utf-8")
            mutated = json.loads(json.dumps(self.report))
            harmful_moved = next(
                c for c in mutated["cases"] if c["label"] == "harmful" and c["action"] == "move"
            )
            harmful_moved["action"] = "flag"
            harmful_moved["level"] = 1
            cand_p.write_text(json.dumps(mutated, sort_keys=True), encoding="utf-8")
            diff = crm.compare_manifests(base_p, cand_p)
            self.assertFalse(diff["ok"])
            self.assertTrue(any(v["kind"] == "swapped_move_flag" for v in diff["violations"]))

    def test_manifest_contains_no_raw_mail_or_addresses(self):
        raw_json = json.dumps(self.report)
        self.assertNotIn("@example.", raw_json)
        self.assertNotIn("From:", raw_json)
        self.assertNotIn("Subject:", raw_json)
        md = epr._render_markdown(self.report, None)
        self.assertIn("Offline Precision & Recall Evaluation (PASS)", md)
        self.assertIn("Harmful caught", md)


class DisposablePgNoPgModeTest(unittest.TestCase):
    def test_no_pg_mode_skips_docker_and_pg_modules(self):
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp) / "tests"
            tdir.mkdir()
            (tdir / "test_unit_ok.py").write_text(
                "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n",
                encoding="utf-8",
            )
            (tdir / "test_db_pg.py").write_text(
                "raise AssertionError('PG test file must be skipped in --no-pg mode')\n",
                encoding="utf-8",
            )
            with patch.object(dpg, "build_docker_run_cmd", side_effect=AssertionError("docker forbidden in --no-pg")):
                rc = dpg.main(["--no-pg", "--root", tmp, "-j", "2"])
            self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
