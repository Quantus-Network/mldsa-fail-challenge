"""Regression checks for publish.py. Run: python3 .github/scripts/publish_test.py"""

import importlib.util
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

os.environ["GITHUB_ACTIONS"] = "true"
os.environ["GITHUB_REPOSITORY"] = "Quantus-Network/mldsa-fail-challenge"

spec = importlib.util.spec_from_file_location("publish", Path(__file__).with_name("publish.py"))
publish = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publish)


class GitHub:
	def __init__(self):
		self.closed = []
		self.fail_push = False

	def run(self, args, **kwargs):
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


DIGEST = "ab" * 32


def artifact(root, run_id, pull_request, score, bench_exit=0, sink_digest=DIGEST, sink=True):
	art = root / f"artifact-{run_id}"
	art.mkdir(exist_ok=True)
	(art / "meta.json").write_text(json.dumps({
		"run_id": run_id,
		"commit": f"{run_id:040x}",
		"pr": pull_request,
		"started": "t",
		"finished": "t",
		"budget_secs": 1,
		"runner": "r",
		"drand": {"round": 1},
		"seed": "s",
		"bench_exit": bench_exit,
		"smoke": False,
		"run_url": "http://example",
	}))
	(art / "score.json").write_text(json.dumps({
		"status": "accepted",
		"score_bits": score,
		"first_over_gh": 2.0,
		"effective_block_size": 3.0,
		"basis_bytes": 12,
		"basis_digest": DIGEST,
	}))
	if sink:
		(art / "sink.json").write_text(json.dumps({
			"budget_secs": 1.0,
			"start_secs": 0.01,
			"snapshots": 3,
			"rejected": 0,
			"last_snapshot_secs": 0.9,
			"basis_digest": sink_digest,
			"basis_bytes": 12,
			"ended": "eof",
		}))
	(art / "report.json").write_text("{}")
	(art / "SUBMISSION.toml").write_text("")
	pr_path = root / f"pr-{run_id}.json"
	pr_path.write_text(json.dumps({"title": "t", "author": {"login": "a"}}))
	return art, pr_path


class RecordsCase(unittest.TestCase):
	def setUp(self):
		self.github = GitHub()
		publish.subprocess.run = self.github.run
		self.root = Path(tempfile.mkdtemp())
		self.records = self.root / "records"
		self.records.mkdir()

	def fold(self, run_id, pull_request, score, **kwargs):
		art, pr_path = artifact(self.root, run_id, pull_request, score, **kwargs)
		saved = publish.sys.stdout
		publish.sys.stdout = sink = io.StringIO()
		try:
			publish.fold(art, self.records, pr_path, 0.0)
		finally:
			publish.sys.stdout = saved
		return json.loads(sink.getvalue())

	def index(self):
		return json.loads((self.records / "index.json").read_text())


class CloseWhilePromotionIsPending(RecordsCase):
	def test_a_later_run_of_the_same_pull_request_leaves_it_open(self):
		self.fold(101, 8, 100.0)
		decision = self.fold(102, 8, 1.0)
		self.assertTrue(decision["promote"])
		self.assertEqual(decision["record_id"], "101")
		index = json.loads((self.records / "index.json").read_text())
		self.assertEqual(index["record"]["id"], "101")
		self.assertEqual(index["record"]["promotion"], "pending")
		self.assertEqual(index["record"]["pr"], 8)
		self.assertNotIn(8, self.github.closed)

	def test_a_different_pull_request_still_closes(self):
		self.fold(101, 8, 100.0)
		self.fold(201, 9, 1.0)
		self.assertNotIn(8, self.github.closed)
		self.assertIn(9, self.github.closed)
		index = json.loads((self.records / "index.json").read_text())
		self.assertEqual(index["record"]["id"], "101")
		self.assertEqual(index["record"]["promotion"], "pending")


class Provenance(RecordsCase):
	"""The scored file must be the one the trusted sink wrote, and the harness must have exited cleanly."""

	def test_a_digest_mismatch_records_the_run_as_failed_and_never_ranks_it(self):
		decision = self.fold(301, 11, 100.0, sink_digest="cd" * 32)
		self.assertEqual(decision["status"], "failed")
		self.assertFalse(decision["promote"])
		index = self.index()
		self.assertIsNone(index["record"])
		self.assertEqual(index["runs"][0]["status"], "failed")
		self.assertEqual(index["runs"][0]["basis_digest"], "cd" * 32)
		run = json.loads((self.records / "runs" / "301.json").read_text())
		self.assertEqual(run["status"], "failed")
		self.assertNotIn("score_bits", run)

	def test_missing_sink_metadata_is_a_failed_run(self):
		decision = self.fold(302, 12, 100.0, sink=False)
		self.assertEqual(decision["status"], "failed")
		self.assertIsNone(self.index()["record"])

	def test_a_non_zero_bench_exit_is_recorded_but_does_not_beat(self):
		decision = self.fold(303, 13, 100.0, bench_exit=1)
		self.assertEqual(decision["status"], "accepted")
		self.assertFalse(decision["promote"])
		index = self.index()
		self.assertIsNone(index["record"])
		self.assertEqual(index["runs"][0]["bench_exit"], 1)
		self.assertEqual(index["runs"][0]["score_bits"], 100.0)

	def test_sink_fields_reach_the_summary(self):
		decision = self.fold(304, 14, 100.0)
		self.assertTrue(decision["promote"])
		summary = self.index()["runs"][0]
		self.assertEqual(summary["snapshots"], 3)
		self.assertEqual(summary["last_snapshot_secs"], 0.9)
		self.assertEqual(summary["basis_digest"], DIGEST)
		self.assertEqual(self.index()["schema"], 3)


def legacy(records, promotion):
	"""A records directory as schema 1 left it: one accepted 100-bit run holding the record."""
	run = {
		"id": "1",
		"commit": "1" * 40,
		"pr": 4,
		"status": "accepted",
		"score_bits": 100.0,
		"bench_exit": 0,
		"smoke": False,
		"promoted": True,
		"promotion": promotion,
		"run_url": "http://example",
	}
	(records / "runs").mkdir()
	(records / "runs" / "1.json").write_text(json.dumps({"schema": 1, **run}))
	(records / "index.json").write_text(json.dumps({"schema": 1, "record": run, "runs": [run]}))


class SchemaMigration(RecordsCase):
	"""Runs recorded under an older schema stay listed but are never the standing record."""

	def test_a_run_does_not_have_to_beat_a_legacy_record(self):
		legacy(self.records, "done")
		decision = self.fold(2, 9, 1.0)
		self.assertTrue(decision["promote"])
		self.assertEqual(decision["record_id"], "2")
		self.assertNotIn("100.0", decision["comment"])
		index = self.index()
		self.assertEqual(index["schema"], 3)
		self.assertEqual(index["record"]["id"], "2")
		self.assertEqual([(r["id"], r["schema"]) for r in index["runs"]], [("2", 3), ("1", 1)])
		self.assertEqual(index["runs"][1]["score_bits"], 100.0)

		# Once migrated, the index is ranked as usual and keeps its marks.
		decision = self.fold(3, 10, 0.5)
		self.assertEqual(decision["record_id"], "2")
		index = self.index()
		self.assertEqual([(r["id"], r["schema"]) for r in index["runs"]], [("3", 3), ("2", 3), ("1", 1)])

	def test_a_schema_2_index_keeps_the_schema_each_run_carries(self):
		"""The index as schema 2 left it: its runs carry their own `schema`, one of them migrated from schema 1."""
		two = {
			"schema": 2,
			"id": "2",
			"commit": "2" * 40,
			"pr": 5,
			"status": "accepted",
			"score_bits": 100.0,
			"bench_exit": 0,
			"smoke": False,
			"promoted": True,
			"promotion": "done",
			"run_url": "http://example",
		}
		one = {**two, "schema": 1, "id": "1", "commit": "1" * 40, "pr": 4, "promoted": False, "promotion": None}
		(self.records / "index.json").write_text(json.dumps({"schema": 2, "record": two, "runs": [two, one]}))
		decision = self.fold(3, 9, 1.0)
		self.assertTrue(decision["promote"])
		self.assertEqual(decision["record_id"], "3")
		self.assertNotIn("100.0", decision["comment"])
		index = self.index()
		self.assertEqual(index["schema"], 3)
		self.assertEqual(index["record"]["id"], "3")
		self.assertEqual([(r["id"], r["schema"]) for r in index["runs"]], [("3", 3), ("2", 2), ("1", 1)])
		self.assertEqual(index["runs"][1]["score_bits"], 100.0)

	def test_a_pending_legacy_promotion_is_dropped(self):
		legacy(self.records, "pending")
		decision = self.fold(2, 9, 1.0, bench_exit=1)
		self.assertFalse(decision["promote"])
		self.assertIsNone(decision["record_commit"])
		self.assertIsNone(decision["record_id"])
		index = self.index()
		self.assertEqual(index["schema"], 3)
		self.assertIsNone(index["record"])
		self.assertIn(9, self.github.closed)

	def test_a_retry_of_a_stored_legacy_run_migrates_the_index(self):
		legacy(self.records, "pending")
		stored = (self.records / "runs" / "1.json").read_bytes()
		decision = self.fold(1, 4, 50.0)
		self.assertFalse(decision["promote"])
		self.assertIsNone(decision["record_commit"])
		self.assertIn("already recorded", decision["comment"])
		index = self.index()
		self.assertEqual(index["schema"], 3)
		self.assertIsNone(index["record"])
		self.assertEqual([(r["id"], r["schema"]) for r in index["runs"]], [("1", 1)])
		self.assertEqual((self.records / "runs" / "1.json").read_bytes(), stored)

	def test_a_retry_of_a_pending_current_record_still_promotes(self):
		self.fold(101, 8, 100.0)
		before = (self.records / "index.json").read_bytes()
		decision = self.fold(101, 8, 100.0)
		self.assertTrue(decision["promote"])
		self.assertEqual(decision["record_id"], "101")
		self.assertEqual((self.records / "index.json").read_bytes(), before)

	def test_marking_a_promotion_reads_a_migrated_index(self):
		legacy(self.records, "done")
		self.fold(2, 9, 1.0)
		publish.mark_promoted(self.records, "2")
		index = self.index()
		self.assertEqual(index["record"]["promotion"], "done")
		self.assertEqual([(r["id"], r["schema"], r["promotion"]) for r in index["runs"]], [("2", 3, "done"), ("1", 1, "done")])

	def test_records_newer_than_this_script_are_refused(self):
		newer = json.dumps({"schema": publish.SCHEMA + 1, "record": None, "runs": []})
		(self.records / "index.json").write_text(newer)
		with self.assertRaises(RuntimeError):
			self.fold(2, 9, 1.0)
		self.assertEqual((self.records / "index.json").read_text(), newer)
		self.assertFalse((self.records / "runs").exists())


if __name__ == "__main__":
	unittest.main()
