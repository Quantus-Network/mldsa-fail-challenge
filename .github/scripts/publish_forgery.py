"""Maintains the forgery board on the records branch.

    publish_forgery.py fold ARTIFACT_DIR FORGERY_RECORDS_DIR PR_JSON [RECORD_MARGIN]
    publish_forgery.py init-orphan RECORDS_ROOT

`fold` writes `runs/<run_id>.json` and rewrites `index.json` under the
forgery records directory (normally `records/forgery/` on the records
branch), then prints a JSON decision for the workflow: the markdown to post
on the pull request. There is no promotion to `main` yet: a new standing
record is marked `promoted` with `promotion: "done"` immediately so the
site can show record / former-record status without waiting on a push.

`init-orphan` writes the empty key-recovery + forgery board shape into a new
records worktree (including tracked `runs/.gitkeep` placeholders) so a
forgery publication that creates the branch before any key-recovery run
still leaves a tree the site sync can copy.

`fold` then commits and pushes the records branch. It closes the pull
request only after that push. A smoke test stays open. Closing is best
effort: a failure is logged and the next publication of that run tries
again.

Runs are immutable: folding a run id that is already recorded reuses the
stored run and only recomputes the decision.

A job that stopped before the run started, for any reason but the
submission failing to compile, is not a run: `meta.json` says so in
`infrastructure_failure`, and `fold` then writes nothing, pushes nothing
and leaves the pull request open. Its run id is not taken.

Only `meta.json`, `sink.json` and `score.json` are trusted. `sink.json` is
written by the trusted forge-sink that owns the scored file; a run is
`accepted` only if the verifier scored exactly the bytes the sink wrote
(their `z_digest` values agree), and otherwise it is recorded as `failed`.
`report.json`, `SUBMISSION.toml`, `subject.txt` and the pull request
author are display-only and never trusted.
"""

import json
import math
import os
import subprocess
import sys
import tomllib
from pathlib import Path

SCHEMA = 1
# Key-recovery board schema written into an orphan records tree so the site
# sync always finds a root index and a tracked runs/ directory.
KEY_RECOVERY_SCHEMA = 3
MAX_TEXT = 2000
SUMMARY_FIELDS = [
	"schema", "id", "commit", "replayed", "pr", "author", "title", "name", "model",
	"harness", "note", "started", "finished", "budget_secs", "runner",
	"status", "rejection", "excess_inf", "excess_l1", "over_count", "max_abs",
	"valid_signature", "bound_b", "public_key_digest", "message", "z_digest",
	"z_bytes", "self_reported", "forge_exit", "snapshots", "last_snapshot_secs",
	"smoke", "promoted", "promotion", "run_url",
]
SINK_FIELDS = ["snapshots", "last_snapshot_secs", "z_digest", "z_bytes"]
TERMINATIONS = ["Deadline", "Overrun", "Watchdog", "Done", "Cancelled", "MaxSteps", "ReducerPanicked"]
META_FIELDS = [
	"commit", "replayed", "pr", "started", "finished", "budget_secs", "runner",
	"forge_exit", "smoke", "run_url",
]


def load_json(path, default=None):
	try:
		return json.loads(path.read_text())
	except FileNotFoundError:
		return default


def text(value):
	return value if isinstance(value, str) and len(value) <= MAX_TEXT else None


def finite(value):
	if type(value) not in (int, float) or not -(2**53) < value < 2**53:
		return None
	return value if math.isfinite(value) else None


def count(value):
	return value if type(value) is int and 0 <= value < 2**53 else None


def load_untrusted(path, parse):
	try:
		value = parse(path.read_text())
	except Exception as e:
		print(f"ignoring {path.name}: {type(e).__name__}: {str(e)[:200]}", file=sys.stderr)
		return {}
	return value if isinstance(value, dict) else {}


def commit_title(artifact, pr):
	try:
		subject = (artifact / "subject.txt").read_text()
	except Exception as e:
		print(f"no title: subject.txt: {type(e).__name__}: {str(e)[:200]}", file=sys.stderr)
		return None
	prefix = f"PR #{pr}: "
	title = subject.removesuffix("\n").removeprefix(prefix)
	if not subject.startswith(prefix) or not title or "\n" in title:
		return None
	return text(title)


def infrastructure_failure(artifact, meta):
	flag = meta.get("infrastructure_failure")
	if type(flag) is not bool:
		raise RuntimeError(f"meta.json: infrastructure_failure is {flag!r}, not true or false")
	if flag:
		scored = [name for name in ("sink.json", "score.json") if (artifact / name).exists()]
		if scored:
			raise RuntimeError(
				f"meta.json reports an infrastructure failure, but the artifact holds {' and '.join(scored)}"
			)
	return flag


def load_run(artifact, pr):
	meta = load_json(artifact / "meta.json")
	sink = load_json(artifact / "sink.json", {})
	score = load_json(artifact / "score.json", {})
	status = score.get("status", "failed")
	if status == "accepted" and not (sink.get("z_digest") and sink["z_digest"] == score.get("z_digest")):
		print("the verifier did not score the file the sink wrote: recording the run as failed", file=sys.stderr)
		status, score = "failed", {}
	report = load_untrusted(artifact / "report.json", json.loads)
	submission = load_untrusted(artifact / "SUBMISSION.toml", tomllib.loads)
	termination = report.get("termination")
	self_reported = {
		"termination": termination if termination in TERMINATIONS else None,
		"counted_steps": count(report.get("counted_steps")),
		"elapsed_secs": finite(report.get("elapsed_secs")),
	}
	author = pr.get("author") if isinstance(pr.get("author"), dict) else {}
	score_fields = {
		k: score.get(k)
		for k in (
			"rejection", "excess_inf", "excess_l1", "over_count", "max_abs",
			"valid_signature", "bound_b", "public_key_digest", "message", "z_digest", "z_bytes",
		)
	}
	return {
		"schema": SCHEMA,
		"id": str(meta["run_id"]),
		**{k: meta.get(k) for k in META_FIELDS},
		"author": text(author.get("login")),
		"title": commit_title(artifact, meta["pr"]),
		**{k: text(submission.get(k)) for k in ["name", "model", "harness", "note"]},
		"status": status,
		**score_fields,
		**{k: sink.get(k) for k in SINK_FIELDS},
		"self_reported": self_reported if any(v is not None for v in self_reported.values()) else None,
		"promoted": False,
		"promotion": None,
	}


def summary(run):
	return {k: run.get(k) for k in SUMMARY_FIELDS}


DEFAULT_RECORD_MARGIN = 10000


def beats(run, record, margin=DEFAULT_RECORD_MARGIN):
	"""Return whether a run takes the standing record.

	Valid signatures outrank non-signatures. Within a tier, a run must improve
	excess_inf by more than `margin`. When `margin` is 0, equal excess_inf is
	still broken by lower excess_l1.
	"""
	if run["status"] != "accepted" or run["smoke"] or run["forge_exit"] != 0:
		return False
	if record is None:
		return True
	run_valid = bool(run.get("valid_signature"))
	record_valid = bool(record.get("valid_signature"))
	if run_valid != record_valid:
		return run_valid
	a_inf, a_l1 = run["excess_inf"], run["excess_l1"]
	b_inf, b_l1 = record["excess_inf"], record["excess_l1"]
	if a_inf < b_inf - margin:
		return True
	return margin == 0 and a_inf == b_inf and a_l1 < b_l1


def comment(run, record_before, new_record, margin=DEFAULT_RECORD_MARGIN):
	if run["status"] == "failed":
		return f"The forgery run [failed]({run['run_url']}); see the job log."
	if run["status"] == "rejected":
		return (
			f"The candidate left by this forgery submission was **rejected** by the judge: "
			f"{run['rejection']}.\n\n[Run log]({run['run_url']})."
		)

	def excess(r, key):
		v = r and r.get(key)
		return str(v) if v is not None else "–"

	def valid(r):
		if not r or r.get("valid_signature") is None:
			return "–"
		return "yes" if r["valid_signature"] else "no"

	lines = [
		"| | this run | record |",
		"|---|---|---|",
		f"| excess_inf | {excess(run, 'excess_inf')} | {excess(record_before, 'excess_inf')} |",
		f"| excess_l1 | {excess(run, 'excess_l1')} | {excess(record_before, 'excess_l1')} |",
		f"| valid_signature | {valid(run)} | {valid(record_before)} |",
		"",
	]
	if run["smoke"]:
		lines.append("Smoke-test run (budget overridden): recorded, never ranked.")
	elif new_record:
		lines.append("**New forgery record.** The board is updated; this track does not yet promote to `main`.")
	else:
		below_margin = (
			run["status"] == "accepted"
			and run.get("forge_exit") == 0
			and run.get("excess_inf") is not None
			and record_before is not None
			and record_before.get("excess_inf") is not None
			and bool(run.get("valid_signature")) == bool(record_before.get("valid_signature"))
			and run["excess_inf"] < record_before["excess_inf"]
			and run["excess_inf"] >= record_before["excess_inf"] - margin
		)
		if below_margin:
			lines.append(
				f"Not a new record: excess_inf improved, but not by more than the {margin}-excess record margin. The run is on the forgery board."
			)
		else:
			lines.append("Not a new record; the run is on the forgery board.")
	lines.append(f"\n[Run log and artifacts]({run['run_url']}).")
	return "\n".join(lines)


UNRECORDED_NOTE = (
	"The forgery job [failed]({run_url}) before the submission ran; see the job log. "
	"Nothing was recorded and this pull request stays open: re-dispatch the Forgery workflow when ready."
)

CLOSE_NOTE = (
	"Recorded on the forgery board. This pull request is closed so finished submissions do not accumulate. "
	"This track does not yet promote a winning submission to `main`."
)


def git(records, *args):
	result = subprocess.run(["git", *args], cwd=records, text=True, capture_output=True)
	if result.returncode != 0:
		print(result.stderr, file=sys.stderr)
		raise RuntimeError(result.stderr.strip() or f"git {' '.join(args)} exited {result.returncode}")
	return result


def push_records(records, message):
	"""Commit and push the records branch from the worktree root above forgery/."""
	if os.environ.get("GITHUB_ACTIONS") != "true":
		return
	root = records.parent if records.name == "forgery" else records
	git(root, "add", "-A")
	diff = subprocess.run(["git", "diff", "--cached", "--quiet"], cwd=root, text=True, capture_output=True)
	if diff.returncode == 0:
		return
	if diff.returncode != 1:
		print(diff.stderr, file=sys.stderr)
		raise RuntimeError(f"git diff exited {diff.returncode}")
	git(root, "commit", "-q", "-m", message)
	git(root, "push", "origin", "HEAD:refs/heads/records")


def close_pull_request(pr, smoke):
	if os.environ.get("GITHUB_ACTIONS") != "true" or smoke or type(pr) is not int or pr <= 0:
		return
	repo = os.environ.get("GITHUB_REPOSITORY", "")
	if not repo:
		return

	def gh(*args):
		result = subprocess.run(["gh", *args], text=True, capture_output=True)
		if result.returncode != 0:
			raise RuntimeError(result.stderr.strip() or f"gh exited {result.returncode}")
		return result.stdout.strip()

	try:
		if gh("pr", "view", str(pr), "--repo", repo, "--json", "state", "--jq", ".state") != "OPEN":
			return
		gh("pr", "comment", str(pr), "--repo", repo, "--body", CLOSE_NOTE)
		gh("api", "-X", "PATCH", f"repos/{repo}/pulls/{pr}", "-f", "state=closed", "-f", "state_reason=completed")
	except Exception as e:
		print(f"leaving pull request #{pr} open: {type(e).__name__}: {str(e)[:300]}", file=sys.stderr)


def write_records(records, index, run=None):
	records.mkdir(parents=True, exist_ok=True)
	if run is not None:
		(records / "runs").mkdir(exist_ok=True)
		(records / "runs" / f"{run['id']}.json").write_text(json.dumps(run, indent=1, allow_nan=False) + "\n")
	(records / "index.json").write_text(json.dumps(index, indent=1, allow_nan=False) + "\n")


def load_index(records):
	index = load_json(records / "index.json", {"schema": SCHEMA, "record": None, "runs": []})
	schema = index["schema"]
	if type(schema) is not int or not 1 <= schema <= SCHEMA:
		raise RuntimeError(f"forgery records schema {schema!r} is not one this script reads; it writes schema {SCHEMA}")
	if schema == SCHEMA:
		return index
	return {"schema": SCHEMA, "record": None, "runs": [{"schema": schema, **run} for run in index["runs"]]}


def decide(status, note):
	return {
		"status": status,
		"promote": False,
		"record_commit": None,
		"record_id": None,
		"comment": note,
	}


def init_orphan(root):
	"""Empty key-recovery and forgery board shape for a brand-new records branch.

	Empty directories are not tracked by Git; without `.gitkeep` files a forgery
	publication that creates `records` before any key-recovery run would push
	a tree with no root `runs/`, and the site sync would fail copying it.
	"""
	root = Path(root)
	(root / "runs").mkdir(parents=True, exist_ok=True)
	(root / "runs" / ".gitkeep").write_text("")
	(root / "index.json").write_text(
		json.dumps({"schema": KEY_RECOVERY_SCHEMA, "record": None, "runs": []}, indent=1) + "\n"
	)
	(root / "forgery" / "runs").mkdir(parents=True, exist_ok=True)
	(root / "forgery" / "runs" / ".gitkeep").write_text("")
	(root / "forgery" / "index.json").write_text(
		json.dumps({"schema": SCHEMA, "record": None, "runs": []}, indent=1) + "\n"
	)


def fold(artifact, records, pr_path, margin=DEFAULT_RECORD_MARGIN):
	pr = load_json(pr_path, {})
	index = load_index(records)
	meta = load_json(artifact / "meta.json")
	run_id = str(meta["run_id"])
	stored = load_json(records / "runs" / f"{run_id}.json")
	record_before = index["record"]

	if stored is None and infrastructure_failure(artifact, meta):
		print(f"run {run_id} stopped before the submission ran: not recorded, pull request left open", file=sys.stderr)
		print(json.dumps(decide("infrastructure-failure", UNRECORDED_NOTE.format(run_url=meta["run_url"]))))
		return

	if stored is not None:
		run, new_record = stored, False
		write_records(records, index)
	else:
		run = load_run(artifact, pr)
		new_record = beats(run, record_before, margin)
		if new_record:
			run["promoted"] = True
			# No main promotion yet: settle the flag so the site shows a standing record.
			run["promotion"] = "done"
			index["record"] = summary(run)
		index["runs"] = [summary(run)] + index["runs"]
		write_records(records, index, run)

	decision = decide(
		run["status"],
		comment(run, record_before, new_record, margin) if stored is None
		else f"Run {run_id} was already recorded; this publication did not change it.",
	)
	push_records(records, f"Forgery run {os.environ.get('RUN_ID', run_id)}: PR #{run.get('pr')}, {run['status']}")
	print(json.dumps(decision))
	close_pull_request(run.get("pr"), bool(run.get("smoke")))


def main():
	command, args = sys.argv[1], sys.argv[2:]
	if command == "fold":
		margin = int(args[3]) if len(args) > 3 else DEFAULT_RECORD_MARGIN
		if margin < 0:
			sys.exit("record margin must be non-negative")
		fold(Path(args[0]), Path(args[1]), Path(args[2]), margin)
	elif command == "init-orphan":
		init_orphan(Path(args[0]))
	else:
		sys.exit(__doc__)


if __name__ == "__main__":
	main()
