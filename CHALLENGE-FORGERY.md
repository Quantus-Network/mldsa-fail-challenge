# The mldsa.fail forgery track

Forge an ML-DSA-44 signature for a public key the harness derives from your
submission, and for one fixed message. This is a second, independent track. It
does **not** change the key-recovery benchmark in [`CHALLENGE.md`](CHALLENGE.md).

You submit code. The harness chooses the public key `(A, t)` and passes it in.
You do not choose that key, and you do not receive the seed or the signing key,
so you cannot sign with it. The message is a published constant. Nothing else
is fixed: not a commitment, not the high bits `w1`, and not the challenge. Your
code may produce its candidate by any method.

## The instance

The message is the same for every submission and every run:

| | value |
| --- | --- |
| Message (ASCII) | `mldsa.fail/forgery-track/message/v1` |
| Message (hex) | `6d6c6473612e6661696c2f666f72676572792d747261636b2f6d6573736167652f7631` |

The public key is not. The trusted host derives an ML-DSA-44 keypair from your
submission's identity mixed with 32 random bytes that stay in the trusted job,
discards the seed and the signing key, and gives your forger only the packed
public key. A run writes that public key beside the score. Locally, `forge`
does the same and records it at `--public-key`.

```rust
pub fn forger(instance: &ForgeryInstance) -> impl Forger
```

`instance.public_key()` is the 1312-byte packed key. `instance.message()` is the
message above. There is no challenge on the instance.

## What contestant code returns

A [`Candidate`](lattice-attack/src/forgery.rs): the response `z` (`l·N = 4·256 =
1024` integer coefficients), the challenge, and the hint. The coefficients are
read modulo `q = 8380417` at their centered representative, so adding `q` to a
coefficient changes nothing. The harness does not replace the challenge or the
hint you put there. The hint is one byte per coefficient, `0` or `1`, and at
most `ω = 80` of them may be `1` — the ML-DSA-44 hint weight. A heavier hint,
or a byte that is not `0` or `1`, is not scored.

## Validity

Ranking uses the ML-DSA high-bits relation, with the infinity-norm bound taken
out. The challenge and hint are the ones in your candidate:

```
challenge == H(μ ‖ w1Encode( UseHint(hint, A·z − c·2^D·t1) ))
```

A candidate that meets this relation receives a finite score even when `z` is
longer than the acceptance bound, as long as the hint has at most `ω = 80`
ones. That weight limit stays; only the infinity-norm bound is lifted. A hint
with 81 ones is not a ranked score and is not a valid signature. A pure norm
minimisation that misses the relation does not score either. The zero vector
misses it, so **the zero vector never scores**. A candidate that fails the
relation is a failed run, not a ranked score.

## The score

With `B = γ₁ − β`, using the ML-DSA-44 constants from the repo
(`γ₁ = 131072`, `β = τ·η = 78`), so **`B = 130994`**:

- **`excess_inf = max_i max(0, |z_i| − B)`** — the ranking metric, lower is
  better.
- **`excess_l1 = Σ_i max(0, |z_i| − B)`** — the tie-break when the record
  margin is 0, lower is better.
- **`over_count = #{ i : |z_i| > B }`** — recorded, never ranked.

### The `B` boundary

FIPS 204 Algorithm 8 accepts a signature only when `‖z‖∞ < γ₁ − β`, *strictly*.
The largest accepted coefficient magnitude is therefore `B − 1 = 130993`; a
coefficient of magnitude exactly `B` fails verification.

So **`excess_inf = 0` is not the same as a valid signature.** Zero excess means
every `|z_i| ≤ B`; a fully valid signature must also pass the strict check,
`max_i |z_i| < B`. The judge reports that separately as `valid_signature`. The
score ranks by `excess_inf`; getting it to `0` is the goal, but only
`valid_signature` means you have a real ML-DSA signature.

## The budget

600 seconds of wall clock per run (`FORGE_SECS`, a repository variable), on the
same dedicated-vCPU runner as the benchmark (`BENCH_RUNNER`). Time is enforced
exactly as in the key-recovery track: your forger runs in a worker process of
its own, `forge-worker`, driven over a pipe by the host, `forge`, which owns the
clock. The clock starts when `forge` is launched, before your `forger()` is
constructed; a forger that has not been built and named by the deadline fails
the run. After every step the worker sends the whole candidate back; a step
counts only if its candidate arrived before the deadline, and the host streams
every counted candidate to a trusted sink with its own clock. The sink keeps the
newest candidate that fully arrived by the deadline, and that copy is the only
thing judged: nothing in your sandbox holds that stream. Return when
`should_stop()` says so, and leave your best `z` as the candidate when you do.

## How to submit

1. Fork this repository and edit **only** `forgery-submission/`. It is a Rust
   crate that exports one function:

   ```rust
   pub fn forger(
       instance: &qp_rusty_crystals_lattice_attack::forgery::ForgeryInstance,
   ) -> impl qp_rusty_crystals_lattice_attack::forgery::Forger
   ```

   `Forger::step` is called repeatedly with the current `&mut Candidate`,
   starting from the all-zero candidate, until the budget is spent; see
   [`lattice-attack/src/forgery.rs`](lattice-attack/src/forgery.rs). Use as many
   threads as you like, and print to standard error only: standard output is the
   pipe to the host. The starter forger leaves the candidate untouched, which
   does not score. Replacing that is the submission.

   To try it locally and judge the result:

   ```
   cargo build --release -p forge-worker --features submission
   cargo run --release -p forge -- --secs 60 --z z.bin --public-key pk.bin
   cargo run --release -p runner -- forge-verify --public-key pk.bin --z z.bin --score score.json
   ```

   Only that `forge-worker` build compiles your crate: the workspace's own
   `cargo test` and `clippy` leave it out, and `forge` itself never links it.

2. Open a pull request against `main`. Your branch may hold as many commits as
   you like, and may be behind `main`; it must change **only**
   `forgery-submission/`, and `forgery-submission/Cargo.toml` must stay
   identical to `main`'s (it sets `build = false`: no build scripts).

3. A maintainer dispatches the Forgery workflow on your pull request's head
   commit. The workflow does not check out or run that commit: it reads its
   `forgery-submission/` tree, replays it onto the current `main` as one commit
   of its own, and builds and scores that. Everything outside your crate is
   therefore `main`'s, whatever your branch is based on. A head that changes
   anything else, holds a symlink or submodule under `forgery-submission/`, or
   alters `forgery-submission/Cargo.toml` is refused before anything is built.
   The result — the score, the derived public key, `z.bin` and the replayed
   commit's hash — is posted as a run artifact, folded onto the forgery board
   under `records/forgery/` on the `records` branch, and commented on the pull
   request. An invalid candidate fails the run job, as in the key-recovery
   track. The randomness that went into the key is not published. A valid
   signature always outranks a non-signature. Otherwise a new standing record
   must improve `excess_inf` by more than the record margin, 10000 by default
   (`FORGERY_RECORD_MARGIN`, a repository variable): repeated runs of the same
   submission vary by a few thousand even with fresh keys, and smaller gains
   are still recorded on the board without replacing the record. When the
   margin is 0, equal `excess_inf` is broken by lower `excess_l1`. This track
   does not yet promote a winning submission to `main`.

## Dependencies and sandbox

As in the key-recovery track: the build uses `main`'s `Cargo.lock` with
`--locked --offline`, so adding a dependency to `forgery-submission/Cargo.toml`
fails the build until that dependency is on `main`. Your crate is built and run
as an unprivileged user with no network access, inside a cgroup that allows at
most 4,096 processes and threads together and the machine's total memory less
2 GiB, with no swap. The build is killed if it takes longer than 15 minutes.
Only the first 16 MiB written to standard error is kept. The scored `z` is
produced only by returning it from `Forger::step`; the trusted sink writes the
scored file, and the trusted `runner forge-verify` judges it.
