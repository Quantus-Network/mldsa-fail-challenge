"""Regression checks for publish_forgery.py. Run: python3 .github/scripts/publish_forgery_test.py"""

import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

real_run = subprocess.run

os.environ["GITHUB_ACTIONS"] = "true"
os.environ["GITHUB_REPOSITORY"] = "Quantus-Network/mldsa-fail-challenge"

spec = importlib.util.spec_from_file_location(
	"publish_forgery", Path(__file__).with_name("publish_forgery.py")
)
publish = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publish)


class GitHub:
	def __init__(self):
		self.closed = []
		self.commands = []
		self.fail_push = False

	def run(self, args, **kwargs):
		self.commands.append(args)

		class Result:
			returncode = 0
			stdout = "OPEN\n"
			stderr = ""

		if args[:3] == ["git", "diff", "--cached"]:
			Result.returncode = 1
		elif self.fail_push and args[:3] == ["git", "push", "origin"]:
			Result.returncode = 1
			Result.stderr = "push failed"
		elif args[:4] == ["gh", "api", "-X", "PATCH"]:
			self.closed.append(int(args[4].rsplit("/", 1)[-1]))
		return Result()


DIGEST = "cd" * 32
ABSENT = object()


def artifact(
	root, run_id, pull_request, excess_inf, excess_l1=0, forge_exit=0, sink_digest=DIGEST,
	sink=True, infrastructure_failure=False, ran=True, valid_signature=False, subject=ABSENT,
):
	art = root / f"artifact-{run_id}"
	art.mkdir(exist_ok=True)
	meta = {
		"track": "forgery",
		"run_id": run_id,
		"commit": f"{run_id:040x}",
		"replayed": f"{run_id:040x}",
		"pr": pull_request,
		"started": "t",
		"finished": "t",
		"budget_secs": 600,
		"runner": {"label": "r", "cpu": "c", "vcpus": 2},
		"forge_exit": forge_exit,
		"smoke": False,
		"run_url": f"http://example/runs/{run_id}",
	}
	if infrastructure_failure is not ABSENT:
		meta["infrastructure_failure"] = infrastructure_failure
	(art / "meta.json").write_text(json.dumps(meta))
	if ran:
		(art / "score.json").write_text(json.dumps({
			"track": "forgery",
			"status": "accepted",
			"excess_inf": excess_inf,
			"excess_l1": excess_l1,
			"over_count": 1 if excess_inf else 0,
			"max_abs": 130994 + excess_inf,
			"valid_signature": valid_signature,
			"bound_b": 130994,
			"public_key_digest": "ab" * 32,
			"message": "6d6c64",
			"z_bytes": 12,
			"z_digest": DIGEST,
		}))
		if sink:
			(art / "sink.json").write_text(json.dumps({
				"budget_secs": 600.0,
				"start_secs": 0.01,
				"snapshots": 3,
				"rejected": 0,
				"last_snapshot_secs": 0.9,
				"z_digest": sink_digest,
				"z_bytes": 12,
				"ended": "eof",
			}))
		(art / "report.json").write_text(json.dumps({}))
	(art / "SUBMISSION.toml").write_text('name = "forge-test"\n')
	if subject is ABSENT:
		subject = f"PR #{pull_request}: forge-test\n"
	if subject is not None:
		(art / "subject.txt").write_text(subject)
	return art


class RecordsCase(unittest.TestCase):
	def setUp(self):
		self.tmp = tempfile.TemporaryDirectory()
		self.root = Path(self.tmp.name)
		self.branch = self.root / "records"
		self.branch.mkdir()
		self.forgery = self.branch / "forgery"
		self.gh = GitHub()
		subprocess.run = self.gh.run

	def tearDown(self):
		subprocess.run = real_run
		self.tmp.cleanup()

	def fold(self, art, pr=None, margin=publish.DEFAULT_RECORD_MARGIN):
		pr_path = self.root / "pr.json"
		pr_path.write_text(json.dumps(pr or {"author": {"login": "alice"}}))
		out = self.root / "decision.json"
		# Capture fold stdout
		import io
		import contextlib
		buf = io.StringIO()
		with contextlib.redirect_stdout(buf):
			publish.fold(art, self.forgery, pr_path, margin)
		out.write_text(buf.getvalue())
		return json.loads(buf.getvalue())

	def index(self):
		return json.loads((self.forgery / "index.json").read_text())

	def test_first_accepted_run_is_record(self):
		art = artifact(self.root, 1, 10, excess_inf=100)
		decision = self.fold(art)
		index = self.index()
		self.assertEqual(index["record"]["id"], "1")
		self.assertEqual(index["record"]["excess_inf"], 100)
		self.assertTrue(index["record"]["promoted"])
		self.assertEqual(index["record"]["promotion"], "done")
		self.assertFalse(decision["promote"])
		self.assertIn("New forgery record", decision["comment"])
		self.assertNotIn("record margin", decision["comment"])
		self.assertEqual(self.gh.closed, [10])

	def test_lower_excess_takes_record(self):
		self.fold(artifact(self.root, 1, 10, excess_inf=100000))
		self.fold(artifact(self.root, 2, 11, excess_inf=50000))
		index = self.index()
		self.assertEqual(index["record"]["id"], "2")
		self.assertEqual(index["runs"][0]["id"], "2")
		self.assertEqual(len(index["runs"]), 2)

	def test_lower_excess_within_margin_does_not_take_record(self):
		self.fold(artifact(self.root, 1, 10, excess_inf=100000))
		decision = self.fold(artifact(self.root, 2, 11, excess_inf=90001))
		self.assertEqual(self.index()["record"]["id"], "1")
		self.assertIn("not by more than the 10000-excess record margin", decision["comment"])

	def test_exact_margin_improvement_does_not_take_record(self):
		self.fold(artifact(self.root, 1, 10, excess_inf=100000))
		decision = self.fold(artifact(self.root, 2, 11, excess_inf=90000))
		self.assertEqual(self.index()["record"]["id"], "1")
		self.assertIn("not by more than the 10000-excess record margin", decision["comment"])

	def test_lower_excess_clearing_margin_takes_record(self):
		self.fold(artifact(self.root, 1, 10, excess_inf=100000))
		decision = self.fold(artifact(self.root, 2, 11, excess_inf=89999))
		self.assertEqual(self.index()["record"]["id"], "2")
		self.assertIn("New forgery record", decision["comment"])
		self.assertNotIn("record margin", decision["comment"])

	def test_valid_signature_outranks_excess(self):
		self.fold(artifact(self.root, 1, 10, excess_inf=5000, valid_signature=False))
		decision = self.fold(artifact(self.root, 2, 11, excess_inf=0, excess_l1=0, valid_signature=True))
		self.assertEqual(self.index()["record"]["id"], "2")
		self.assertIn("New forgery record", decision["comment"])
		self.assertNotIn("record margin", decision["comment"])

	def test_valid_signature_replaces_zero_excess_non_signature(self):
		self.fold(artifact(self.root, 1, 10, excess_inf=0, excess_l1=0, valid_signature=False))
		self.fold(artifact(self.root, 2, 11, excess_inf=0, excess_l1=0, valid_signature=True))
		self.assertEqual(self.index()["record"]["id"], "2")

	def test_invalid_signature_does_not_replace_valid(self):
		self.fold(artifact(self.root, 1, 10, excess_inf=0, valid_signature=True))
		self.fold(artifact(self.root, 2, 11, excess_inf=0, excess_l1=0, valid_signature=False))
		self.assertEqual(self.index()["record"]["id"], "1")

	def test_equal_excess_inf_with_better_l1_does_not_take_record_when_margin_positive(self):
		self.fold(artifact(self.root, 1, 10, excess_inf=100000, excess_l1=500000))
		self.fold(artifact(self.root, 2, 11, excess_inf=100000, excess_l1=499999))
		self.assertEqual(self.index()["record"]["id"], "1")

	def test_zero_margin_keeps_excess_l1_tie_break(self):
		self.fold(artifact(self.root, 1, 10, excess_inf=50, excess_l1=200), margin=0)
		self.fold(artifact(self.root, 2, 11, excess_inf=50, excess_l1=100), margin=0)
		self.assertEqual(self.index()["record"]["id"], "2")

	def test_zero_margin_does_not_replace_equal_or_worse_scores(self):
		self.fold(artifact(self.root, 1, 10, excess_inf=50, excess_l1=100), margin=0)
		self.fold(artifact(self.root, 2, 11, excess_inf=50, excess_l1=100), margin=0)
		self.fold(artifact(self.root, 3, 12, excess_inf=50, excess_l1=200), margin=0)
		self.assertEqual(self.index()["record"]["id"], "1")

	def test_zero_margin_duplicate_valid_signature_does_not_replace_record(self):
		self.fold(artifact(self.root, 1, 10, excess_inf=0, excess_l1=0, valid_signature=True), margin=0)
		self.fold(artifact(self.root, 2, 11, excess_inf=0, excess_l1=0, valid_signature=True), margin=0)
		self.assertEqual(self.index()["record"]["id"], "1")

	def test_nonzero_forge_exit_comment_does_not_blame_the_margin(self):
		self.fold(artifact(self.root, 1, 10, excess_inf=100000))
		decision = self.fold(artifact(self.root, 2, 11, excess_inf=1, forge_exit=1))
		self.assertEqual(self.index()["record"]["id"], "1")
		self.assertIn("Not a new record; the run is on the forgery board.", decision["comment"])
		self.assertNotIn("record margin", decision["comment"])

	def test_worse_run_does_not_take_record(self):
		self.fold(artifact(self.root, 1, 10, excess_inf=50))
		decision = self.fold(artifact(self.root, 2, 11, excess_inf=100))
		self.assertEqual(self.index()["record"]["id"], "1")
		self.assertIn("Not a new record", decision["comment"])

	def test_digest_mismatch_records_failed(self):
		art = artifact(self.root, 1, 10, excess_inf=1, sink_digest="00" * 32)
		decision = self.fold(art)
		run = json.loads((self.forgery / "runs" / "1.json").read_text())
		self.assertEqual(run["status"], "failed")
		self.assertIsNone(self.index()["record"])
		self.assertIn("failed", decision["comment"])

	def test_nonzero_forge_exit_not_ranked(self):
		self.fold(artifact(self.root, 1, 10, excess_inf=100, forge_exit=1))
		self.assertIsNone(self.index()["record"])
		self.assertEqual(self.index()["runs"][0]["status"], "accepted")

	def test_infrastructure_failure_unrecorded(self):
		art = artifact(self.root, 1, 10, excess_inf=1, ran=False, infrastructure_failure=True)
		decision = self.fold(art)
		self.assertEqual(decision["status"], "infrastructure-failure")
		self.assertFalse((self.forgery / "index.json").exists())
		self.assertEqual(self.gh.closed, [])

	def test_idempotent_refold(self):
		art = artifact(self.root, 1, 10, excess_inf=100)
		self.fold(art)
		decision = self.fold(art)
		self.assertIn("already recorded", decision["comment"])
		self.assertEqual(len(self.index()["runs"]), 1)


class OrphanLayoutCase(unittest.TestCase):
	def test_init_orphan_tracks_runs_directories(self):
		"""A forgery-first records branch must leave a tree the site sync can copy."""
		with tempfile.TemporaryDirectory() as tmp:
			root = Path(tmp) / "records"
			root.mkdir()
			real_run(["git", "init", "-q"], cwd=root, check=True)
			real_run(["git", "config", "user.email", "test@example.com"], cwd=root, check=True)
			real_run(["git", "config", "user.name", "test"], cwd=root, check=True)
			publish.init_orphan(root)
			real_run(["git", "add", "-A"], cwd=root, check=True)
			tracked = real_run(
				["git", "ls-files"], cwd=root, check=True, text=True, capture_output=True,
			).stdout.splitlines()
			self.assertIn("runs/.gitkeep", tracked)
			self.assertIn("forgery/runs/.gitkeep", tracked)
			self.assertIn("index.json", tracked)
			self.assertIn("forgery/index.json", tracked)
			# Empty directories alone are not enough: without the placeholders
			# Git would omit runs/ and the site sync would ENOENT on copy.
			self.assertNotIn("runs", tracked)
			index = json.loads((root / "index.json").read_text())
			self.assertEqual(index["schema"], publish.KEY_RECOVERY_SCHEMA)
			self.assertIsNone(index["record"])
			self.assertEqual(index["runs"], [])


if __name__ == "__main__":
	unittest.main()
