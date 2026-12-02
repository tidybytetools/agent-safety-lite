#!/usr/bin/env python3
"""Offline tests for the free 12-check safety scanner."""
import json, os, subprocess, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCAN = os.path.join(ROOT, "skills", "agent-safety-lite", "scripts", "agent_safety_scan.py")
CLEAN = os.path.join(HERE, "fixtures", "clean")
DIRTY = os.path.join(HERE, "fixtures", "dirty")
SECRETS = [
    "ghp_" + ("A" * 36),
    "AKIATTTTTTTTTTTTTTTT",
    "supersecretvalue",
]


def run_scan(root, extra=None, markdown=None):
    fd, out_json = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    cmd = [sys.executable, SCAN, root, "--json", out_json]
    if extra:
        cmd.extend(extra)
    if markdown:
        cmd.extend(["--markdown", markdown])
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    with open(out_json, encoding="utf-8") as f:
        data = json.load(f)
    os.remove(out_json)
    return proc, data


class LiteTests(unittest.TestCase):
    def test_clean_is_go(self):
        proc, data = run_scan(CLEAN)
        self.assertEqual(data.get("verdict"), "GO", proc.stdout)
        self.assertEqual(proc.returncode, 0)
        failed = [r["id"] for r in data["results"] if r["status"] == "fail"]
        self.assertEqual(failed, [])
        self.assertEqual(len(data["results"]), 12)

    def test_dirty_fails_all_twelve(self):
        proc, data = run_scan(DIRTY)
        self.assertEqual(data.get("verdict"), "NO-GO")
        self.assertEqual(proc.returncode, 1)
        failed = {r["id"] for r in data["results"] if r["status"] == "fail"}
        self.assertEqual(len(failed), 12, failed)

    def test_paid_checks_are_absent(self):
        with open(SCAN, encoding="utf-8") as f:
            src = f.read()
        for cid in ("A04", "B02", "B04", "C04", "D04", "E02", "F01", "G01"):
            self.assertNotIn('@check("%s"' % cid, src)
        proc, data = run_scan(DIRTY, extra=["--ids", "A04,F01,G01"])
        self.assertEqual(data.get("results"), [])

    def test_only_three_manual_questions(self):
        _, data = run_scan(CLEAN)
        self.assertEqual(len(data["manual"]), 3)

    def test_stdout_does_not_print_secret_values(self):
        proc, data = run_scan(DIRTY)
        blob = (proc.stdout or "") + (proc.stderr or "") + json.dumps(data)
        for s in SECRETS:
            self.assertNotIn(s, blob)


if __name__ == "__main__":
    unittest.main()
