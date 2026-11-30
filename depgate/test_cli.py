import json
from pathlib import Path
from subprocess import run
import sys
from tempfile import TemporaryDirectory
import unittest


ROOT = Path(__file__).resolve().parent


class DeliveryTests(unittest.TestCase):
    def invoke(self, *args):
        return run([sys.executable, "-B", "-X", "utf8", str(ROOT / "depgate.py"), *map(str, args)],
                   capture_output=True, encoding="utf-8")

    def test_replay_and_supplement(self):
        with TemporaryDirectory() as tmp:
            for extra, name, expected in [
                ([], "first", (1, 1, 1, 2)),
                (["--logs", ROOT / "examples/extra-logs.json"], "second", (2, 0, 1, 4)),
            ]:
                output = Path(tmp) / name
                args = ["run", "--input", ROOT / "examples/events.json", "--out", output, *extra]
                result = self.invoke(*args)
                self.assertEqual(result.returncode, 0, result.stderr)
                summary = json.loads((output / "summary.json").read_text("utf-8"))
                self.assertEqual((*[summary["states"][k] for k in ("confirmed", "pending", "excluded")],
                                  summary["policy_objects"]), expected)
                self.assertEqual(self.invoke(*args).returncode, 0)
                self.assertEqual(len(json.loads((output / "dependencies.json").read_text("utf-8"))["edges"]), expected[0])
                report = (output / "report.html").read_text("utf-8")
                self.assertIn("依赖与门控审查", report)
                self.assertEqual(report.count('class="edge"'), 3)
            previous = (Path(tmp) / "first/summary.json").read_bytes()
            changed = self.invoke(*args, "--out", Path(tmp) / "first")
            self.assertNotEqual(changed.returncode, 0)
            self.assertEqual((Path(tmp) / "first/summary.json").read_bytes(), previous)

    def test_archive_fixture(self):
        with TemporaryDirectory() as tmp:
            output = Path(tmp) / "replay"
            result = self.invoke("run", "--input", ROOT / "examples/qymh.json", "--out", output)
            self.assertEqual(result.returncode, 0, result.stderr)
            summary = json.loads((output / "summary.json").read_text("utf-8"))
            self.assertEqual(summary["states"], {"confirmed": 2, "pending": 0, "excluded": 2})
            self.assertEqual(summary["policy_objects"], 4)

    def test_portable_raw_window(self):
        with TemporaryDirectory() as tmp:
            bundle, output = Path(tmp) / "bundle", Path(tmp) / "result"
            imported = self.invoke("import-native", "--batch", ROOT / "examples/native-window",
                                   "--window", "b1-t000", "--out", bundle)
            self.assertEqual(imported.returncode, 0, imported.stderr)
            result = self.invoke("run", "--input", bundle / "input.json", "--out", output)
            self.assertEqual(result.returncode, 0, result.stderr)
            summary = json.loads((output / "summary.json").read_text("utf-8"))
            self.assertEqual(summary["states"], {"confirmed": 2, "pending": 1, "excluded": 2})
            self.assertEqual(summary["policy_objects"], 4)
            for file in (ROOT / "review-native").iterdir():
                self.assertEqual((output / file.name).read_bytes(), file.read_bytes(), file.name)
