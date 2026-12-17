//! Timed lattice-reduction challenge against the q-ary lattice of an ML-DSA public matrix.
//!
//! See `README.md` for the design. In short:
//!
//! - [`instance`] turns a public seed into the lattice a key-recovery attack on ML-DSA reduces,
//!   minus the public key's target, so there is no secret and no short vector behind it.
//! - [`basis`] is the plain integer representation exchanged between the harness, reducers and the
//!   verifier.
//! - [`gso`] computes Gram–Schmidt profiles, both a fast `f64` version for progress traces and a
//!   certified fixed-point `BigInt` version from the exact Gram matrix that the verifier trusts.
//! - [`modp`] computes determinants modulo hash-derived primes, which is how the verifier decides
//!   exactly that a submission generates the whole lattice.
//! - [`verify`] decides whether a submitted basis generates the instance's lattice and scores it by
//!   log-potential improvement.
//! - [`blocksize`] reads that potential as an effective BKZ block size, the number the leaderboard
//!   shows.
//! - [`harness`] defines the [`Reducer`] trait contestants implement, runs one under a wall-clock
//!   budget, and produces a [`Report`].
//! - [`reducers`] holds the reference implementations (LLL, progressive BKZ).
//! - [`forgery`] is the independent signature-forgery track: a public key derived per submission,
//!   the fixed message, a candidate `(z, challenge, hint)`, and a judge that scores how far `z`
//!   exceeds the acceptance bound `B = γ₁ − β`.

pub mod basis;
pub mod blocksize;
pub mod forgery;
pub mod gso;
pub mod harness;
pub mod instance;
pub mod modp;
pub mod reducers;
pub mod verify;

pub use basis::Basis;
pub use forgery::{
	drive_forger, Candidate, Forger, ForgeryInstance, ForgeryRejection, ForgeryScore, B,
	FORGERY_MESSAGE, PUBLIC_KEY_BYTES, Z_LEN,
};
pub use gso::Profile;
pub use harness::{run, Budget, Observer, Reducer, Report, Step, StepContext, Termination};
pub use instance::{Instance, InstanceError, Variant, Q};
pub use verify::{Rejection, Score};
