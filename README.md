# mldsa.fail challenge

How much of the ML-DSA-44 public-matrix lattice can your algorithm reduce in a
fixed time on fixed hardware?

This repository holds the challenge: the instance generator and certified
verifier (`lattice-attack`), `bench` (runs the submission under the timed
harness, in a worker process of its own), `bench-worker` (the only binary
that links contestant code), the trusted `runner` (seed derivation and
scoring, never linked to the submission), and `key-recovery-submission/`, the one crate
contestants edit, which is built only inside the benchmark sandbox, never by
the workspace's own builds and tests. `main`
always contains the best verified reducer. Results are published at
[mldsa.fail](https://mldsa.fail).

## Two tracks

- **Key recovery** (the original): reduce the ML-DSA-44 public-matrix lattice
  as far as you can. The instance is fresh per run; the score is the
  log-potential improvement. See [`CHALLENGE.md`](CHALLENGE.md).
- **Signature forgery**: the harness derives an ML-DSA-44 public key from the
  submission and the forger returns a candidate for the fixed message. The
  score is how far the response `z` exceeds `B = γ₁ − β` after the high-bits
  relation, with the norm bound removed. It shares the same trust boundary and
  sandbox but its own crate (`forgery-submission`), host (`forge`), worker
  (`forge-worker`) and judge (`lattice-attack::forgery`, `runner forge-verify`).
  See [`CHALLENGE-FORGERY.md`](CHALLENGE-FORGERY.md).
