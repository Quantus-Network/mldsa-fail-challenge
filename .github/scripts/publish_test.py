"""Regression checks for publish.py. Run: python3 .github/scripts/publish_test.py"""

import importlib.util
import io
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

# RecordsCase replaces subprocess.run with a double; the workflow's own scripts need the real one.
real_run = subprocess.run
WORKFLOW = Path(__file__).parents[1] / "workflows" / "benchmark.yml"

os.environ["GITHUB_ACTIONS"] = "true"
os.environ["GITHUB_REPOSITORY"] = "Quantus-Network/mldsa-fail-challenge"

spec = importlib.util.spec_from_file_location("publish", Path(__file__).with_name("publish.py"))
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


DIGEST = "ab" * 32
ABSENT = object()


def artifact(
	root, run_id, pull_request, score, bench_exit=0, sink_digest=DIGEST, sink=True,
	infrastructure_failure=False, ran=True, report=None, subject=ABSENT, live_title="t",
	head=None,
):
	"""What the bench job uploads. `ran=False` leaves out everything the run step and the verifier write."""
	art = root / f"artifact-{run_id}"
	art.mkdir(exist_ok=True)
	meta = {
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
		"run_url": f"http://example/runs/{run_id}",
	}
	if head is not None:
		meta["head"] = head
	if infrastructure_failure is not ABSENT:
		meta["infrastructure_failure"] = infrastructure_failure
	(art / "meta.json").write_text(json.dumps(meta))
	if ran:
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
		(art / "report.json").write_text(json.dumps({} if report is None else report))
	(art / "SUBMISSION.toml").write_text("")
	if subject is ABSENT:
		subject = f"PR #{pull_request}: t\n"
	if subject is not None:
		(art / "subject.txt").write_text(subject)
	# What `gh pr view` says when the run is published, hours after dispatch.
	pr_path = root / f"pr-{run_id}.json"
	pr_path.write_text(json.dumps({"title": live_title, "author": {"login": "a"}}))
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
		self.assertIsNone(decision["record_pr"])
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


class InfrastructureFailure(RecordsCase):
	"""A job that stopped before the run started, through no fault of the submission, leaves no trace in the records."""

	def unrecorded(self, run_id, pull_request):
		return self.fold(run_id, pull_request, 0.0, infrastructure_failure=True, ran=False)

	def test_it_is_not_written_to_the_records(self):
		decision = self.unrecorded(401, 20)
		self.assertEqual(decision["status"], "infrastructure-failure")
		self.assertEqual(list(self.records.iterdir()), [])

		self.fold(402, 21, 100.0)
		before = (self.records / "index.json").read_bytes()
		self.github.commands.clear()
		self.unrecorded(403, 20)
		self.assertEqual((self.records / "index.json").read_bytes(), before)
		self.assertEqual([p.name for p in (self.records / "runs").iterdir()], ["402.json"])
		self.assertEqual([c for c in self.github.commands if c[0] == "git"], [])

	def test_it_leaves_the_pull_request_open(self):
		self.unrecorded(401, 20)
		self.assertEqual(self.github.closed, [])
		self.assertEqual(self.github.commands, [])

	def test_its_comment_says_to_dispatch_benchmark_again(self):
		comment = self.unrecorded(401, 20)["comment"]
		self.assertIn("http://example/runs/401", comment)
		self.assertIn("before the submission ran", comment)
		self.assertIn("Nothing was recorded", comment)
		self.assertIn("dispatch Benchmark again", comment)

	def test_it_still_reports_the_pending_promotion_of_another_pull_request(self):
		self.fold(402, 21, 100.0)
		decision = self.unrecorded(403, 20)
		self.assertTrue(decision["promote"])
		self.assertEqual(decision["record_id"], "402")
		self.assertEqual(decision["record_commit"], f"{402:040x}")
		self.assertEqual(decision["record_pr"], 21)

	def test_promotion_uses_the_dispatched_head_when_the_run_recorded_one(self):
		head = "ab" * 20
		decision = self.fold(405, 22, 100.0, head=head)
		self.assertTrue(decision["promote"])
		self.assertEqual(decision["record_commit"], head)
		self.assertEqual(decision["record_pr"], 22)
		self.assertEqual(self.index()["record"]["head"], head)
		self.assertEqual(self.index()["record"]["commit"], f"{405:040x}")

	def test_a_submission_that_did_not_build_is_still_a_failed_run(self):
		"""No score and no sink, but the flag says the submission's own build is what failed."""
		decision = self.fold(404, 20, 0.0, infrastructure_failure=False, ran=False)
		self.assertEqual(decision["status"], "failed")
		self.assertEqual([(r["id"], r["status"]) for r in self.index()["runs"]], [("404", "failed")])
		self.assertIn(20, self.github.closed)

	def test_a_missing_or_malformed_flag_stops_publication(self):
		for run_id, flag in enumerate([ABSENT, None, "false", 0, 1, []], start=410):
			with self.subTest(flag=flag), self.assertRaises(RuntimeError):
				self.fold(run_id, 20, 100.0, infrastructure_failure=flag)
		self.assertEqual(list(self.records.iterdir()), [])
		self.assertEqual(self.github.closed, [])

	def test_a_flagged_artifact_that_was_scored_stops_publication(self):
		with self.assertRaises(RuntimeError):
			self.fold(420, 20, 100.0, infrastructure_failure=True)
		art, pr_path = artifact(self.root, 421, 20, 0.0, infrastructure_failure=True, ran=False)
		(art / "sink.json").write_text("{}")
		with self.assertRaises(RuntimeError):
			publish.fold(art, self.records, pr_path, 0.0)
		self.assertEqual(list(self.records.iterdir()), [])
		self.assertEqual(self.github.closed, [])

	def test_the_next_run_of_that_pull_request_is_recorded(self):
		self.fold(402, 21, 100.0)
		self.unrecorded(403, 20)
		decision = self.fold(405, 20, 50.0)
		self.assertEqual(decision["status"], "accepted")
		self.assertEqual([r["id"] for r in self.index()["runs"]], ["405", "402"])
		self.assertIn(20, self.github.closed)

	def test_a_second_attempt_of_the_same_run_is_recorded(self):
		"""Unlike a recorded run, an unrecorded one does not pin its run id."""
		self.unrecorded(403, 20)
		decision = self.fold(403, 20, 50.0)
		self.assertEqual(decision["status"], "accepted")
		self.assertEqual([r["id"] for r in self.index()["runs"]], ["403"])


class DisplayText(RecordsCase):
	"""Contestant text on the board: the title frozen at dispatch, and no free-form termination."""

	def run_of(self, run_id):
		return json.loads((self.records / "runs" / f"{run_id}.json").read_text())

	def test_the_title_is_the_one_frozen_at_dispatch(self):
		self.fold(501, 15, 100.0, subject="PR #15: Faster BKZ tours\n", live_title="Edited after dispatch")
		self.assertEqual(self.run_of(501)["title"], "Faster BKZ tours")
		self.assertEqual(self.index()["runs"][0]["title"], "Faster BKZ tours")

	def test_a_subject_that_does_not_name_this_pull_request_gives_no_title(self):
		subjects = [
			None,
			"",
			"Faster BKZ tours\n",
			"PR #16: Faster BKZ tours\n",
			"PR #1: Faster BKZ tours\n",
			"PR #15:Faster BKZ tours\n",
			"PR #15: \n",
			"PR #15: Faster\nBKZ tours\n",
			"PR #15: " + "x" * (publish.MAX_TEXT + 1) + "\n",
		]
		for run_id, subject in enumerate(subjects, start=510):
			with self.subTest(subject=subject):
				decision = self.fold(run_id, 15, 1.0, subject=subject, live_title="Edited after dispatch")
				self.assertEqual(decision["status"], "accepted")
				self.assertIsNone(self.run_of(run_id)["title"])

	def test_only_the_termination_values_of_the_harness_are_kept(self):
		kept = ["Deadline", "Overrun", "Watchdog", "Done", "Cancelled", "MaxSteps", "ReducerPanicked"]
		dropped = ["deadline", "Deadline ", "", "<b>Deadline</b>", "x" * 100, 5, True, None, ["Deadline"], {"Deadline": 1}]
		for run_id, value in enumerate(kept + dropped, start=530):
			with self.subTest(termination=value):
				self.fold(run_id, 15, 1.0, report={"termination": value, "counted_steps": 3})
				expected = value if value in kept and type(value) is str else None
				self.assertEqual(
					self.run_of(run_id)["self_reported"],
					{"termination": expected, "counted_steps": 3, "elapsed_secs": None},
				)

	def test_the_termination_list_matches_the_harness(self):
		"""`Termination` is serialized by its variant names; a new variant must be added to publish.py too."""
		source = (Path(__file__).parents[2] / "lattice-attack" / "src" / "harness.rs").read_text()
		found = re.search(r"((?:#\[[^\n]*\]\n)+)pub enum Termination \{\n(.*?)\n\}", source, re.DOTALL)
		self.assertIsNotNone(found)
		attributes, body = found.groups()
		self.assertNotIn("serde(", attributes)
		lines = [line.strip() for line in body.splitlines() if not line.strip().startswith("///")]
		self.assertTrue(all(re.fullmatch(r"\w+,", line) for line in lines), lines)
		self.assertEqual(sorted(line[:-1] for line in lines), sorted(publish.TERMINATIONS))


def workflow_step(name):
	"""The `env` block and the `run` script of a step of the bench job, as benchmark.yml has them."""
	lines = WORKFLOW.read_text().splitlines()
	start = lines.index(f"      - name: {name}")
	end = next(i for i in range(start + 1, len(lines)) if lines[i].startswith("      - ") or not lines[i].startswith(" " * 6) and lines[i])
	step = lines[start + 1:end]
	run = step.index("        run: |")
	script = [line for line in step[run + 1:] if not line.strip() or line.startswith(" " * 10)]
	assert len(script) == len(step) - run - 1, f"{name}: `run` is not the last key of the step"
	env = {}
	if "        env:" in step:
		for line in step[step.index("        env:") + 1:]:
			if not line.startswith(" " * 10):
				break
			key, value = line.strip().split(": ", 1)
			env[key] = value
	return env, "\n".join(line[10:] for line in script) + "\n"


STUBS = {
	# `$SANDBOX <command>` and `sudo <command>` run the command; sudo can be made to fail.
	"sandboxed": 'exec "$@"',
	"sudo": '[ -z "$STUB_SUDO_FAILS" ] || exit 1\nexec "$@"',
	# A build that leaves the worker behind, or a compile error, after STUB_BUILD_SECS if that is set.
	"cargo": '[ -z "$STUB_BUILD_SECS" ] || sleep "$STUB_BUILD_SECS"\n'
		'[ -n "$STUB_COMPILES" ] || { echo "error: could not compile"; exit 101; }\n'
		'mkdir -p target/release && : > target/release/bench-worker && chmod +x target/release/bench-worker',
	"lscpu": 'echo "Model name:    Stub CPU"',
	"nproc": "echo 4",
	"git": "exit 1",
}


class BenchJobFlag(RecordsCase):
	"""What the bench job writes into `infrastructure_failure`, by running the workflow's own build and metadata scripts."""

	def setUp(self):
		super().setUp()
		self.bin = self.root / "bin"
		self.bin.mkdir()
		for name, body in STUBS.items():
			(self.bin / name).write_text(f"#!/bin/sh\n{body}\n")
			(self.bin / name).chmod(0o755)
		self.job = self.root / "job"
		(self.job / "work" / "src").mkdir(parents=True)
		(self.job / "cgroup").mkdir()

	def step(self, name, env):
		"""Run a step the way the runner does (`bash -e`); its outcome, its outputs and its `env` block."""
		step_env, script = workflow_step(name)
		self.assertNotIn("${{", script)
		output = self.job / f"output-{name.split()[0]}"
		output.write_text("")
		(self.job / "script.sh").write_text(script)
		result = real_run(
			["bash", "-e", str(self.job / "script.sh")], cwd=self.job, text=True, capture_output=True,
			env={
				"PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}",
				"GITHUB_OUTPUT": str(output),
				"GITHUB_STEP_SUMMARY": str(self.job / "summary"),
				**env,
			},
		)
		outputs = dict(line.split("=", 1) for line in output.read_text().splitlines())
		return "success" if result.returncode == 0 else "failure", outputs, step_env

	def build(self, compiles, sudo_fails=False, left_running="", limit_secs=60, build_secs=None):
		(self.job / "cgroup" / "cgroup.procs").write_text(left_running)
		env = {
			"WORK": str(self.job / "work"), "CGROUP": str(self.job / "cgroup"), "SANDBOX": str(self.bin / "sandboxed"),
			"BUILD_TIMEOUT_SECS": str(limit_secs),
		}
		if build_secs is not None:
			env["STUB_BUILD_SECS"] = str(build_secs)
		if compiles:
			env["STUB_COMPILES"] = "1"
		if sudo_fails:
			env["STUB_SUDO_FAILS"] = "1"
		outcome, outputs, _ = self.step("Build the submission (sandboxed)", env)
		return {"steps.build.outcome": outcome, **{f"steps.build.outputs.{k}": v for k, v in outputs.items()}}

	def meta(self, context):
		"""The meta.json "Record metadata" writes, given the values of the `steps` context."""
		step_env, _ = workflow_step("Record metadata")
		env = {
			"COMMIT": "c" * 40, "PR": "7", "SECS": "60", "GITHUB_RUN_ID": "501",
			"GITHUB_SERVER_URL": "https://github.com", "GITHUB_REPOSITORY": "o/r",
			"RUNNER_TEMP": str(self.job),
		}
		given = {"PR_INPUT": "7", "RUNNER_LABEL": "stub", "SMOKE": "false"}
		for key, value in step_env.items():
			expression = re.fullmatch(r"\$\{\{ (steps\.\w+\.(?:outcome|outputs\.\w+)) \}\}", value)
			if key in given:
				env[key] = given[key]
			else:
				# A step that was skipped, or failed before it set an output, gives the empty string.
				self.assertIsNotNone(expression, f"{key}: {value}")
				env[key] = context.get(expression.group(1), "")
		outcome, _, _ = self.step("Record metadata", env)
		self.assertEqual(outcome, "success")
		return json.loads((self.job / "trusted" / "meta.json").read_text())

	def test_a_cleanup_that_fails_after_the_submission_compiled_is_an_infrastructure_failure(self):
		for fault in ({"sudo_fails": True}, {"left_running": "4242\n"}):
			with self.subTest(fault):
				build = self.build(compiles=True, **fault)
				self.assertEqual(build["steps.build.outcome"], "failure")
				self.assertIs(self.meta(build)["infrastructure_failure"], True)

	def test_such_a_job_is_not_recorded_and_its_pull_request_stays_open(self):
		self.meta(self.build(compiles=True, sudo_fails=True))
		pr_path = self.root / "pr.json"
		pr_path.write_text(json.dumps({"author": {"login": "a"}}))
		saved = publish.sys.stdout
		publish.sys.stdout = sink = io.StringIO()
		try:
			publish.fold(self.job / "trusted", self.records, pr_path, 0.0)
		finally:
			publish.sys.stdout = saved
		self.assertEqual(json.loads(sink.getvalue())["status"], "infrastructure-failure")
		self.assertEqual(list(self.records.iterdir()), [])
		self.assertEqual(self.github.closed, [])

	def test_a_submission_that_does_not_compile_is_its_own_failure(self):
		build = self.build(compiles=False)
		self.assertEqual(build["steps.build.outcome"], "failure")
		self.assertIs(self.meta(build)["infrastructure_failure"], False)

	def test_a_build_killed_at_the_time_limit_is_its_own_failure(self):
		build = self.build(compiles=True, limit_secs=1, build_secs=3)
		self.assertEqual(build["steps.build.outcome"], "failure")
		self.assertNotIn("steps.build.outputs.compiled", build)
		self.assertIs(self.meta(build)["infrastructure_failure"], False)

	def test_a_job_that_stops_between_a_clean_build_and_the_run_is_an_infrastructure_failure(self):
		build = self.build(compiles=True)
		self.assertEqual(build["steps.build.outcome"], "success")
		self.assertIs(self.meta(build)["infrastructure_failure"], True)

	def test_a_job_that_stops_before_the_build_is_an_infrastructure_failure(self):
		self.assertIs(self.meta({"steps.build.outcome": "skipped"})["infrastructure_failure"], True)

	def test_a_run_that_started_is_never_an_infrastructure_failure(self):
		build = self.build(compiles=True)
		started = {**build, "steps.run.outputs.started": "2026-12-17T00:00:00Z"}
		self.assertIs(self.meta(started)["infrastructure_failure"], False)


if __name__ == "__main__":
	unittest.main()
