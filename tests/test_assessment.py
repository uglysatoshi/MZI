import json
import math
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from assessment import assess, matrix_weights, read_model, read_profile
from reporting import record_assessment


ROOT = Path(__file__).resolve().parents[1]


class AssessmentTests(unittest.TestCase):
    def test_known_comparison_weights(self):
        order = ["a", "b", "c"]
        judgment = {
            "order": order,
            "matrix": [[1, 2, 4], [0.5, 1, 2], [0.25, 0.5, 1]],
        }
        diagnostic = matrix_weights(judgment, order, "test")
        for key, expected in zip(order, (4 / 7, 2 / 7, 1 / 7)):
            self.assertAlmostEqual(diagnostic["weights"][key], expected)
        self.assertAlmostEqual(diagnostic["cr"], 0)

    def test_inconsistent_matrix_warns(self):
        profile = read_profile(ROOT / "examples" / "partial.json")
        diagnostics, fingerprint = read_model()
        model = json.loads((ROOT / "model.json").read_text(encoding="utf-8"))
        domains = model["domains"]
        domains["matrix"] = [[1, 9, 1 / 9], [1 / 9, 1, 9], [9, 1 / 9, 1]]
        diagnostics["domains"] = matrix_weights(domains, domains["order"], "domains")
        result = assess(profile, diagnostics, fingerprint)
        self.assertGreater(result["consistency"]["domains"]["cr"], 0.10)
        self.assertEqual(len(result["warnings"]), 1)

    def test_history_only_compares_matching_models(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "history.sqlite3"
            diagnostics, fingerprint = read_model()
            for name, model_id in (("initial", fingerprint), ("advanced", "other"), ("partial", fingerprint)):
                profile = read_profile(ROOT / "examples" / f"{name}.json")
                result = assess(profile, diagnostics, model_id)
                record_assessment(path, result)

            first, different, latest = result["history"]
            self.assertIsNone(first["delta"])
            self.assertFalse(different["comparable"])
            self.assertIsNone(different["delta"])
            self.assertAlmostEqual(
                latest["delta"]["overall"], latest["scores"]["overall"] - first["scores"]["overall"]
            )

    def test_cli_exports_the_assessment_and_rejects_invalid_input(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = ROOT / "examples" / "partial.json"
            command = [sys.executable, "-B", str(ROOT / "assess_security.py")]
            env = dict(os.environ, PYTHONUTF8="1")
            run = subprocess.run(
                [*command, str(path)], cwd=root, env=env, encoding="utf-8",
                capture_output=True, timeout=30
            )
            self.assertEqual(run.returncode, 0, run.stderr)
            (report_dir,) = (root / "reports").iterdir()
            self.assertEqual({p.name for p in report_dir.iterdir()}, {"report.txt", "report.json", "report.html"})
            result = json.loads((report_dir / "report.json").read_text(encoding="utf-8"))
            self.assertAlmostEqual(result["overall_score"], 63.44345746348717)
            gaps = [item["lost_points"] for item in result["recommendations"]]
            self.assertEqual(gaps, sorted(gaps, reverse=True))
            self.assertAlmostEqual(math.fsum(gaps), 100 - result["overall_score"])

            invalid = json.loads(path.read_text(encoding="utf-8"))
            invalid["maturity"]["ids"]["multi_thread"] = True
            bad_path = root / "invalid.json"
            bad_path.write_text(json.dumps(invalid), encoding="utf-8")
            run = subprocess.run(
                [*command, str(bad_path)], cwd=root, env=env, encoding="utf-8",
                capture_output=True, timeout=30
            )
            self.assertEqual(run.returncode, 2, run.stderr)
            self.assertIn("maturity.ids.multi_thread", run.stderr)
            with closing(sqlite3.connect(root / "history.sqlite3")) as db:
                count, = db.execute("SELECT COUNT(*) FROM assessments").fetchone()
            self.assertEqual(count, 1)
