# Repository Guide

## Purpose

This repository is the mldsa.fail challenge: contestants submit a lattice
reduction algorithm as the `key-recovery-submission` crate, a fixed runner times it on a
fresh ML-DSA-44 public-matrix lattice, and a certified verifier scores the
basis it leaves behind. `CHALLENGE.md` is the contract with contestants;
keep it true when changing anything it describes.

## Layout

- `lattice-attack/` – instance generation, the `Reducer` harness, the
 certified verifier, `β_eff`, the binary basis format. Trusted. Also
 `forgery`: the second track's per-submission ML-DSA-44 public key, its
 `Candidate` `(z, challenge, hint)` and binary format, the signature-forgery
 judge (the high-bits relation with the norm bound removed, scored against
 `B = γ₁ − β`), the `Forger` trait and the `drive_forger` timed driver.
 Nothing in it depends on contestant code.
- `runner/` – trusted binary: `seed` (verifies the drand beacon against the
 pinned chain and the clock before deriving the seed), `sink` and `verify`
 for the key-recovery track, and `forge-sink` and `forge-verify` for the
 forgery track. Also a small library used by the hosts and the workers: CLI
 helpers, the snapshot stream framing (shared by both tracks), the sink's
 acceptance rules (generic over a validator: `Options::for_basis` /
 `for_candidate`), and the two host–worker protocols (`worker`,
 `forge_worker`). Must never depend on `key-recovery-submission` or `forgery-submission`.
- `bench/` – the key-recovery host: runs the reducer under the harness in a
 worker process it starts, and streams every counted basis to `runner sink`,
 which writes the one the workflow scores. Never links `key-recovery-submission` and
 has no feature that could.
- `bench-worker/` – the only binary that links `key-recovery-submission`, and only under
 its `submission` feature; takes the steps the host asks for and answers
 each with the basis, over its standard input and output.
- `forge/` – the forgery host: the key-recovery `bench` analogue. Runs the
 forger under `drive_forger` in a `forge-worker` it starts, and streams every
 counted candidate to `runner forge-sink`. Never links `forgery-submission`.
- `forge-worker/` – the only binary that links `forgery-submission`, and only
 under its `submission` feature; the forgery analogue of `bench-worker`.
- `key-recovery-submission/` – the contestant's reducer crate (key-recovery track).
 `main` always holds the record. Not a workspace member. Its `Cargo.toml`
 sets `build = false` and every submission must keep it identical to `main`'s.
- `forgery-submission/` – the contestant's forger crate (forgery track). Same
 rules and freeze as `key-recovery-submission/`; also not a workspace member.
- `.github/workflows/` – `benchmark` (maintainer dispatch on a PR head →
 trusted replay of its `key-recovery-submission/` onto `main` as one commit;
 job `bench`: sandboxed run → trusted verify → artifact; job `publish`:
 records branch, promotion to `main`, PR comment, site dispatch) and
 `forgery` (maintainer dispatch on a PR head → trusted replay of its
 `forgery-submission/` onto `main` as one commit → sandboxed forgery run →
 trusted `forge-verify` → artifact; job `publish`: folds into
 `records/forgery/`, PR comment, site dispatch — no promotion to `main`
 yet). `.github/scripts/publish.py` holds the key-recovery records logic;
 `publish_forgery.py` holds the forgery board.
- Branch `records` – key-recovery `index.json` and `runs/<run_id>.json`
  (written by `benchmark`'s `publish` job) plus `forgery/index.json` and
  `forgery/runs/` (written by `forgery`'s `publish` job). The site reads it.

## Working rules

- Trust boundary first. Contestant code runs only in its worker —
  `bench-worker` for key recovery, `forge-worker` for forgery — as the
  `contestant` user, with no network, in a cgroup with process and memory
  limits, with the toolchain outside `$HOME`, in a process that holds
  nothing of the run but its pipes to the host. Nothing else builds it:
  each worker links its submission crate only under its `submission`
  feature, which only that track's workflow (`benchmark.yml`, `forgery.yml`)
  enables. Never enable that feature, or pass `--all-features`, anywhere
  else: scripts, CI, or editor settings (leave rust-analyzer's
  `cargo.features` at its default, never `"all"`). Keep the submission
  `Cargo.toml` freeze in the workflows that build it (`key-recovery-submission/` in
  `benchmark`, `forgery-submission/` in `forgery`), which is
  what stops a submission running code at build time. Anything that scores
  or publishes must be reachable without linking either submission crate
  and must not trust `report.json`, `events.jsonl` or the process exit
  code: the exit code may block a promotion, never earn one.
- Scores come from `runner verify` on the basis the trusted sink wrote.
  `bench`, outside the sandbox, streams the harness's snapshots on its
  standard output; `runner sink`, with its own clock, keeps the newest one
  that fully arrived by the deadline and is the only writer of
  `trusted/basis.bin`; `publish.py` records a run as `accepted` only if the
  verifier's digest matches the sink's, and `beats()` also requires
  `bench_exit == 0`. The sandbox never holds the stream or a path to the
  scored file: a worker that wrote frames of its own would only be writing
  to the host, which parses its replies as bases. Do not add any other path
  from a run to a number on the board.
- Every contestant-controlled input crosses the boundary through one guarded
  path, and a new one must too. The worker's replies: read by the host one
  bounded frame at a time, parsed as a basis of the instance's dimension.
  The basis: only through the sink. Files from the submission commit: read
  from the git object store, regular mode, bounded size. Contestant text
  (the reducer's name and what `report.json` carries of it,
  `SUBMISSION.toml`, PR title): typed and bounded in `publish.py`, strict
  JSON out. Contestant stdout is the reply pipe and reaches only the host;
  its stderr is the host's, which goes through a FIFO that keeps only the
  first `SANDBOX_LOG_MAX_BYTES`, and reaches the job log only inside
  `::stop-commands::` markers. The sandbox never sees `.git`, the seed or
  a token.
- The `publish` job runs from `main` with write access (`publish` is a job of
  `benchmark` and of `forgery`, each dispatched on `main`). Scoring jobs must
  never check out, build or execute pull request content; copying the
  submission crate is the limit. `publish` is not a separate `workflow_run`
  workflow: a `workflow_call` smoke run must not publish, and publication
  stays a job of the scoring workflow.
- Workflow hygiene: pin every action to a commit SHA with its version in a
  comment, pin tools installed in CI to a version, use
  `persist-credentials: false` on any checkout that does not push, and cache
  no build output (`target/`) in CI.
- Keep the verifier exact. `f64` is fine for `β_eff` and reporting, not for
  acceptance.
- Any change to the instance, the scoring, the budget or the seed derivation
  invalidates comparability with earlier runs. Bump the relevant version
  string (`mldsa.fail/seed/v1`, basis magic, records `schema`) and say so in
  `CHALLENGE.md`.
- Hard tabs, `./clippy.sh` clean, `cargo test --workspace --locked` green
  before pushing.
- Do not merge, approve, deploy or dispatch a scored run without direct
  authorization for that action.

## Testing the workflows

`workflow_dispatch` only exists on `main`, so a branch exercises
`benchmark.yml` through its `workflow_call` entry point from a temporary
workflow on that branch, with `secs`, `n` and `m` overrides for a
minutes-long smoke test on `ubuntu-latest`. The caller must grant
`permissions: {contents: write, pull-requests: write}`: GitHub validates
the called workflow's job permissions against the caller's before any `if`
runs, even though the `publish` job is skipped under a push event. Remove
the temporary workflow before merging. Smoke runs stay unpublished: `publish`
runs only for `workflow_dispatch` on `main`. The `publish` job only runs from
`main`. A scored dispatch takes the pull request number and head SHA, with no
budget or instance override.

```yaml
name: Smoke
on: { push: { branches: [my-branch] } }
permissions: { contents: write, pull-requests: write }
jobs:
  smoke:
    uses: ./.github/workflows/benchmark.yml
    with: { commit: <pull request head>, pr: "0", secs: "60", n: "60", m: "60" }
```
