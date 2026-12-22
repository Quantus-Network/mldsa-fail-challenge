# The mldsa.fail challenge

Reduce the ML-DSA-44 public-matrix lattice as far as you can in a fixed time
on fixed hardware. The code is the submission: every run is public, every
winning algorithm lands on `main` for the next contestant to build on.

## The instance

Each run gets a fresh instance of the q-ary lattice of a full ML-DSA-44
public matrix: `A` is the `1024 × 1024` integer expansion of `ExpandA(ρ)`
and the lattice is

```
L = { (x, y) ∈ Z¹⁰²⁴ × Z¹⁰²⁴ : y ≡ x·Aᵀ (mod q) }
```

of dimension `d = 2048` (`n = m = 1024`, `q = 8380417`), generated from a
seed nobody can choose:

```
seed = SHAKE256("mldsa.fail/seed/v1" ‖ drand randomness ‖ submission commit)
```

The drand beacon round is the latest one of the League of Entropy's default
chain when the run starts. The workflow first replays the pull request head
onto `main`; that submission commit is fixed before the beacon is read. The
runner checks the round's BLS signature against that chain's
public key and that the round was scheduled within the last 60 seconds, and
stops the run otherwise: whoever serves the beacon can at most hand over a
genuine round from that minute, not choose the seed. The round and its
randomness are recorded with every run.
Instances carry no public key and
no planted secret: the lattice is the one a key-recovery attack reduces,
minus the public key's target row, so there is nothing to find other than a
shorter basis. On a real key, with that target appended as one extra row,
the lattice-estimator puts recovery at BKZ block size β ≈ 423; `β_eff` below
is read on the same scale, and the question is how close an algorithm gets
in the time it has.

## What is measured

The trusted verifier re-derives the instance from the seed and checks that
the basis you left behind generates the same lattice: exact integer
membership plus determinant checks modulo three primes in `[2^62, 2^63)`
derived by hashing the basis. It then computes the log-potential of the
Gram–Schmidt profile from the exact integer Gram matrix with big-integer
Cholesky, certified to within 10⁻⁶ nats. Verification is limited to 30
minutes on the runner (an honest basis takes about ten); a basis that is
not certified within the limit is rejected, like any other basis the
verifier cannot certify.

- **`score_bits`** `= (P(B₀) − P(B)) / ln 2`, the decrease in log-potential
  from the starting basis. This is the ranking metric. Every LLL swap
  decreases it. A BKZ insertion lowers the front of its block but can raise
  the potential elsewhere in the block, so a single tour can give back a
  fraction of a bit; the sink scores the newest basis it received, not the
  best one.
- **`β_eff`** is the headline number. It is the block size at which an
  idealised BKZ (Z-shaped profile on a q-ary lattice, GSA slope from the
  root Hermite factor) would reach the same log-potential. It is a monotone
  function of `score_bits`, so the two never disagree about order.

Both are computed from the basis alone. Nothing your process prints, times,
or reports is used.

## The budget

The budget is a fixed wall-clock time per run, currently
`BENCH_SECS` (a repository variable; the initial value is 7200 s and will be
calibrated and announced before the challenge opens). Your reducer runs
alone on a dedicated-vCPU runner (label in `BENCH_RUNNER`); the CPU model
and vCPU count are recorded with every run.

Time is enforced outside your process. Your reducer runs in a worker
process of its own, `bench-worker`, driven over a pipe by the host, `bench`,
which owns the harness and the clock. The clock starts when `bench` is
launched, before your `reducer()` is constructed. After every step the
worker sends the whole basis back; the harness counts a step only if its
basis has arrived before the deadline, and streams every counted basis at
once to a trusted sink with its own clock. The sink keeps the newest basis
that has fully arrived by the deadline, and that copy is the only thing that
gets scored: nothing in your sandbox holds that stream. A step that returns
too close to the deadline for its basis to arrive in time is lost, so return
when `should_stop()` says so. Once the run is over the host stops asking
for steps, `ctx.cancelled()` turns true in a step still running, and your
sandbox is killed.

## How to submit

1. Fork this repository and edit **only** `key-recovery-submission/`. It is a Rust crate
   that exports one function:

   ```rust
   pub fn reducer() -> impl qp_rusty_crystals_lattice_attack::Reducer
   ```

   `Reducer::step` is called repeatedly with the current `&mut Basis` until
   the budget is spent; see `lattice-attack/src/harness.rs`. Use as many
   threads as you like, and print to standard error only: standard output
   is the pipe to the host. Fill in `key-recovery-submission/SUBMISSION.toml` so the
   board can say what you did. To try it on a small instance and score the
   result:

   ```
   cargo build --release -p bench-worker --features submission
   cargo run --release -p bench -- \
     --seed <64 hex digits> --secs 60 --n 60 --m 60 --basis basis.bin
   cargo run --release -p runner -- verify \
     --seed <same seed> --n 60 --m 60 --basis basis.bin --score score.json
   ```

   Only that `bench-worker` build compiles your crate: the workspace's own
   `cargo test` and `clippy` leave it out, and `bench` itself never links
   it.

2. Open a pull request against `main`. Your branch may hold as many commits as
   you like, and may be behind `main`; it must change **only**
   `key-recovery-submission/`, and `key-recovery-submission/Cargo.toml` must stay
   identical to `main`'s (it sets `build = false`: no build scripts).

3. A maintainer dispatches the Benchmark workflow on your pull request's head
   commit. The workflow does not check out or run that commit: it reads its
   `key-recovery-submission/` tree, replays it onto the current `main` as one commit
   of its own, and builds and scores that. Everything outside your crate is
   therefore `main`'s, whatever your branch is based on. A head that changes
   anything else, holds a symlink or submodule under `key-recovery-submission/`, or
   alters `key-recovery-submission/Cargo.toml` is refused before anything is built.
   Runs are expensive, so maintainers will ask for a sentence about what changed
   before dispatching a repeat. Push again and ask again.

4. The result is posted on your pull request, with the seed, the drand round,
   the run log and the basis as artifacts. If it beats the standing record by
   more than 10000 bits (`PROMOTION_MARGIN_BITS`), your `key-recovery-submission/` is
   committed to `main` and your name goes on the board at
   [mldsa.fail](https://mldsa.fail).
   The pull request is then closed. A publication that did not finish leaves
   it open. If the benchmark job stops before your code runs, for any reason
   but your crate failing to compile, nothing is recorded: the pull request
   stays open and a maintainer dispatches Benchmark again. Merging the pull
   request is not how a record lands on `main`.

## Dependencies and sandbox

The build uses `main`'s `Cargo.lock` with `--locked --offline`, and the
lockfile records `key-recovery-submission`'s own dependency list, so adding any
dependency to `key-recovery-submission/Cargo.toml` fails the build. If you need a crate,
open a separate pull request that adds it to `key-recovery-submission/Cargo.toml` and
`Cargo.lock` and say why; once that is on `main`, submissions can use it.
A submission must also leave `key-recovery-submission/Cargo.toml` identical to the copy
on `main` (merge `main` if yours is behind). That copy sets `build = false`:
build scripts are not allowed.
Your crate is built and run as an unprivileged user with no network access,
inside a cgroup that allows at most 4,096 processes and threads together
and the machine's total memory less 2 GiB, with no swap. A process that goes
over the memory limit is killed, which ends the run as a panic in your
reducer would: on the last basis the harness counted, which is then scored
as usual. The build is killed, and the run fails, if it takes
longer than 15 minutes. Only the first 16 MiB written to standard error
is kept in the run's log; the rest is discarded.

## What is not allowed

- Changing anything outside `key-recovery-submission/`, or `key-recovery-submission/Cargo.toml`.
- Build scripts (`key-recovery-submission/build.rs` or any other).
- Reading the seed, the instance or anything else from outside the harness.
- Precomputation keyed to a specific instance. Instances are fresh per run.
- Producing the scored basis by any means other than returning it from
  `Reducer::step`. Your process holds nothing but its pipes to the host; the
  scored file is written only by the trusted sink, from the host's own
  snapshots, and is checked for lattice membership: a step that returns
  anything but a basis of the instance's lattice forfeits the run.

## Comparability

Two runs of the same code differ by the seed and by timing noise. A run takes
the record only if it beats the standing score by more than the promotion
margin (`PROMOTION_MARGIN_BITS`, a repository variable: 10000 bits). Three
full 7200 s Progressive BKZ runs, block sizes 10 through 60, spread by 9645
bits (`score_bits` max − min) on the reference runner. Smoke-test runs with a
reduced budget or instance are not published and never ranked. Runs are recorded
once: re-running a benchmark attempt does not change what was recorded for
that run.

Runs recorded under records schema 1 measured the budget differently: the
clock started after the reducer was constructed and the basis was taken from
the sandbox 15 s after the deadline. They are not comparable with runs
recorded under any later schema and are never the standing record.

Runs recorded under records schema 2 reduced a lattice of dimension 2049
that carried a target row `(0, t1·2¹³, 1)` with `t1` uniform in
`[0, 1024)ᵐ`. Since `q = 1023·2¹³ + 1`, that made `(0, t1, −1023)` a short
vector of every instance, worth about 10 000 bits to anyone who inserted
it. Schema 3 runs reduce the homogeneous lattice described above
(`d = 2048`), so schema 2 scores are not comparable with them and are never
the standing record.
