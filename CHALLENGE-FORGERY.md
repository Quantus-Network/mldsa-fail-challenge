# The mldsa.fail forgery track

Forge a signature for a fixed ML-DSA-44 public key and message: find a short
response vector `z` that passes the real verification check. This is a second,
independent track. It does **not** change the key-recovery benchmark in
[`CHALLENGE.md`](CHALLENGE.md); the instance, the success condition and the
score are all different.

Finding *some* `z` that satisfies the verification equation is easy linear
algebra over `Z_q`. The hard part, and the whole score, is making `z` short in
the infinity norm.

## The instance

One fixed ML-DSA-44 public key `(A, t1)` and one fixed message, the same for
every contestant and every run — no per-run drand lattice. The public key is the
packed bytes committed at
[`lattice-attack/src/forgery_public_key.bin`](lattice-attack/src/forgery_public_key.bin).
Only the public key is published: it was generated from one-shot OS randomness
and the secret key was discarded, so **no seed recovers the signing key** — a
genuine signature is exactly the forgery the track asks for.

| | value |
| --- | --- |
| Message (ASCII) | `mldsa.fail/forgery-track/message/v1` |
| Message (hex) | `6d6c6473612e6661696c2f666f72676572792d747261636b2f6d6573736167652f7631` |
| Public-key SHAKE256 | `ad7eb3c3b3fc05ebeec1d947803ba145b24d9aa1f0082523147227af1a9a009f` |
| Challenge `c̃` (hex) | `224fb2eedec7499b1f03b6c441e31c1fd1b4f8274043e326c9602d25d0149cda` |

You get the instance in code without recomputing it:

```rust
use qp_rusty_crystals_lattice_attack::forgery::ForgeryInstance;
let instance = ForgeryInstance::fixed();
instance.public_key();     // &[u8; 1312], the packed ML-DSA-44 public key
instance.message();        // the message bytes
instance.challenge_seed(); // c̃, the fixed challenge
```

The target commitment is fixed to `w1 = 0`, so the challenge is the publicly
computable `c̃ = H(μ ‖ w1Encode(0))` with `μ = CRH(H(pk) ‖ 0 ‖ 0 ‖ m)` and the
hint empty. A valid `z` is one for which the stock ML-DSA verifier accepts the
signature `(c̃, z, ∅)`.

## What contestant code returns

A candidate `z`: the `l·N = 4·256 = 1024` integer coefficients of the ML-DSA
response vector, as a
[`Candidate`](lattice-attack/src/forgery.rs). The coefficients are read modulo
`q = 8380417` at their centered representative, so adding `q` to any coefficient
changes nothing.

## Validity

A `z` is judged by the **real ML-DSA high-bits predicate**, the same check the
verifier already uses:

```
c̃ == H(μ ‖ w1Encode( UseHint(∅, A·z − c·2^D·t1) ))
```

A pure norm minimisation that ignores this equation is invalid. The zero vector
fails it, so **the zero vector never scores**. A `z` that fails the predicate is
a failed run, not a ranked score.

## The score

With `B = γ₁ − β`, using the ML-DSA-44 constants from the repo
(`γ₁ = 131072`, `β = τ·η = 78`), so **`B = 130994`**:

- **`excess_inf = max_i max(0, |z_i| − B)`** — the ranking metric, lower is
  better.
- **`excess_l1 = Σ_i max(0, |z_i| − B)`** — the tie-break, lower is better.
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
   pub fn forger() -> impl qp_rusty_crystals_lattice_attack::forgery::Forger
   ```

   `Forger::step` is called repeatedly with the current `&mut Candidate`,
   starting from the all-zero vector, until the budget is spent; see
   [`lattice-attack/src/forgery.rs`](lattice-attack/src/forgery.rs). Use as many
   threads as you like, and print to standard error only: standard output is the
   pipe to the host. The reference forger returns `ForgeryInstance::fixed()
   .particular_solution()` — the free linear solution, a valid forgery whose
   coefficients fill `Z_q`, far over `B`. Shortening it is the challenge.

   To try it locally and judge the result:

   ```
   cargo build --release -p forge-worker --features submission
   cargo run --release -p forge -- --secs 60 --z z.bin
   cargo run --release -p runner -- forge-verify --z z.bin --score score.json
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
   The result — the score, `z.bin` and the replayed commit's hash — is posted
   as a run artifact.

## Dependencies and sandbox

As in the key-recovery track: the build uses `main`'s `Cargo.lock` with
`--locked --offline`, so adding a dependency to `forgery-submission/Cargo.toml`
fails the build until that dependency is on `main`. Your crate is built and run
as an unprivileged user with no network access, and the scored `z` is produced
only by returning it from `Forger::step`; the trusted sink writes the scored
file, and the trusted `runner forge-verify` judges it.
