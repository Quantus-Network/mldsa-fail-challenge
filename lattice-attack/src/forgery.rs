//! The signature-forgery track: a Module-SIS forgery against a fixed
//! ML-DSA-44 public key and message.
//!
//! The key-recovery track reduces a q-ary lattice; this one is different. The
//! instance is one fixed public key `(A, t)` and one fixed message, the same
//! for every contestant (see [`ForgeryInstance::fixed`]). A submission returns
//! a candidate `z`: the `l·N = 1024` coefficients of the ML-DSA response
//! vector. The judge accepts `z` only if it satisfies the *real* ML-DSA
//! verification predicate — the high-bits check the stock verifier uses — for
//! the fixed challenge and an empty hint, i.e. the stock verifier accepts the
//! signature `(c̃, z, ∅)`. Solving the equation with some (long) `z` is easy
//! linear algebra over `Z_q`; the score is how short `z` is in the infinity
//! norm.
//!
//! ## Score
//!
//! With `B = γ₁ − β` (for ML-DSA-44, `131072 − 78 = 130994`):
//!
//! - `excess_inf = max_i max(0, |z_i| − B)` — the ranking metric, lower better.
//! - `excess_l1  = Σ_i max(0, |z_i| − B)` — the tie-break, lower better.
//! - `over_count = #{ i : |z_i| > B }` — recorded, never ranked.
//!
//! `|z_i|` is the centered representative modulo `q`. A `z` that fails the
//! high-bits predicate (the zero vector among them) is a failed run, not a
//! ranked score.
//!
//! ## The `B` boundary
//!
//! FIPS 204 Algorithm 8 accepts a signature only when `‖z‖∞ < γ₁ − β`,
//! *strictly*. The largest accepted coefficient magnitude is therefore
//! `B − 1 = 130993`; a coefficient of magnitude exactly `B` fails
//! verification. So `excess_inf = 0` (every `|z_i| ≤ B`) is **not** the same
//! as a valid signature: a fully valid signature must also pass the strict
//! check, which [`ForgeryScore::valid_signature`] reports separately.

use core::fmt;

use qp_rusty_crystals_dilithium::{
	fips202::{shake256, shake256_absorb, shake256_finalize, shake256_squeeze, Shake256State},
	packing,
	params::{self, ml_dsa_44 as p44},
	poly::{self, Poly},
	polyvec::{self, Polyvec},
};
use serde::{Deserialize, Serialize};

use crate::{
	harness::{Budget, Step, StepContext, Termination, MAX_WALL, STEP_BACKLOG},
	instance::Q,
};
use std::{
	sync::{
		atomic::{AtomicBool, Ordering},
		mpsc::{self, RecvTimeoutError},
		Arc, Mutex,
	},
	thread,
	time::Instant,
};

const K: usize = p44::K;
const L: usize = p44::L;
const GAMMA2: usize = p44::GAMMA2;
const TAU: usize = p44::TAU;
const CD: usize = p44::C_DASH_BYTES;
const W1: usize = p44::POLYW1_PACKEDBYTES;
const KW1: usize = K * W1;
const PK: usize = p44::PUBLICKEYBYTES;
const RING_DIM: usize = params::N as usize;
const SHIFT_D: u32 = params::D as u32;

/// Coefficients of a candidate `z`: `l` polynomials of `N` coefficients each.
pub const Z_LEN: usize = L * RING_DIM;

/// ML-DSA-44 `γ₁`, the mask coefficient range.
pub const GAMMA1: i64 = p44::GAMMA1 as i64;
/// ML-DSA-44 `β = τ·η`, the signing rejection margin.
pub const BETA: i64 = p44::BETA as i64;
/// The acceptance bound `B = γ₁ − β`. FIPS 204 accepts a signature only when
/// `‖z‖∞ < B` strictly, so the largest accepted coefficient magnitude is
/// `B − 1`; `excess_inf = 0` only means every `|z_i| ≤ B`, which is a weaker
/// condition than a valid signature.
pub const B: i64 = GAMMA1 - BETA;

/// The fixed ML-DSA-44 public key `(A, t1)` the track forges against, packed as
/// FIPS 204 `pkEncode`. Generated once by honest key generation; the secret key
/// and the entropy that produced it were discarded, so no one can sign — the
/// track is to forge, not to recover the key. This public data *is* the
/// instance: there is no seed to publish.
pub static FORGERY_PUBLIC_KEY: &[u8; PK] = include_bytes!("forgery_public_key.bin");

/// The fixed message every contestant forges a signature for. Published in the
/// docs.
pub const FORGERY_MESSAGE: &[u8] = b"mldsa.fail/forgery-track/message/v1";

/// A candidate response vector `z`: `Z_LEN` integer coefficients.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
	pub coeffs: Vec<i64>,
}

const CANDIDATE_MAGIC: &[u8] = b"mldsa.fail forgery z v1\n";

impl Candidate {
	/// The all-zero candidate: a valid shape, but never a valid forgery.
	pub fn zeros() -> Self {
		Candidate { coeffs: vec![0; Z_LEN] }
	}

	pub fn new(coeffs: Vec<i64>) -> Self {
		Candidate { coeffs }
	}

	/// Compact encoding: magic, coefficient count, then every coefficient as a
	/// zigzag LEB128 varint.
	pub fn write_binary(&self, mut w: impl std::io::Write) -> std::io::Result<()> {
		let len = u32::try_from(self.coeffs.len()).map_err(|_| invalid("too many coefficients"))?;
		let mut buf = Vec::with_capacity(CANDIDATE_MAGIC.len() + 4 + 5 * self.coeffs.len());
		buf.extend_from_slice(CANDIDATE_MAGIC);
		buf.extend_from_slice(&len.to_le_bytes());
		for &x in &self.coeffs {
			let mut zigzag = ((x << 1) ^ (x >> 63)) as u64;
			while zigzag >= 0x80 {
				buf.push(zigzag as u8 | 0x80);
				zigzag >>= 7;
			}
			buf.push(zigzag as u8);
		}
		w.write_all(&buf)
	}

	/// Upper bound on the [`Self::write_binary`] size of a `len`-coefficient
	/// candidate: the header plus at most ten varint bytes per coefficient.
	pub fn max_binary_len(len: usize) -> usize {
		CANDIDATE_MAGIC.len() + 4 + 10 * len
	}

	/// Inverse of [`Self::write_binary`] for a candidate of exactly `len`
	/// coefficients. Streams the input and rejects any other length and
	/// trailing bytes, so an untrusted file is bounded.
	pub fn read_binary(mut r: impl std::io::BufRead, len: usize) -> std::io::Result<Candidate> {
		let mut header = [0u8; CANDIDATE_MAGIC.len() + 4];
		r.read_exact(&mut header)?;
		if &header[..CANDIDATE_MAGIC.len()] != CANDIDATE_MAGIC {
			return Err(invalid("not a candidate file"));
		}
		if u32::from_le_bytes(header[CANDIDATE_MAGIC.len()..].try_into().unwrap()) != len as u32 {
			return Err(invalid("unexpected coefficient count"));
		}
		let coeffs =
			(0..len).map(|_| read_varint(&mut r)).collect::<std::io::Result<Vec<i64>>>()?;
		if !r.fill_buf()?.is_empty() {
			return Err(invalid("trailing bytes"));
		}
		Ok(Candidate { coeffs })
	}
}

fn invalid(msg: &str) -> std::io::Error {
	std::io::Error::new(std::io::ErrorKind::InvalidData, msg)
}

fn read_varint(r: &mut impl std::io::BufRead) -> std::io::Result<i64> {
	let (mut value, mut shift) = (0u64, 0u32);
	loop {
		let byte = *r.fill_buf()?.first().ok_or_else(|| invalid("truncated"))?;
		r.consume(1);
		if shift >= 64 {
			return Err(invalid("varint too long"));
		}
		value |= u64::from(byte & 0x7f) << shift;
		if byte < 0x80 {
			return Ok(((value >> 1) as i64) ^ -((value & 1) as i64));
		}
		shift += 7;
	}
}

/// Why a candidate `z` is not a ranked score.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ForgeryRejection {
	/// `z` did not have exactly [`Z_LEN`] coefficients.
	WrongLength { len: usize, expected: usize },
	/// `z` does not satisfy the ML-DSA verification predicate (the high-bits
	/// check). The zero vector fails here.
	EquationUnsatisfied,
}

impl fmt::Display for ForgeryRejection {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			ForgeryRejection::WrongLength { len, expected } =>
				write!(f, "candidate has {len} coefficients, expected {expected}"),
			ForgeryRejection::EquationUnsatisfied =>
				write!(f, "z does not satisfy the ML-DSA verification predicate"),
		}
	}
}

impl std::error::Error for ForgeryRejection {}

/// A scored forgery. Lower `excess_inf` wins, `excess_l1` breaks ties.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgeryScore {
	/// `max_i max(0, |z_i| − B)`: the ranking metric.
	pub excess_inf: i64,
	/// `Σ_i max(0, |z_i| − B)`: the tie-break.
	pub excess_l1: i64,
	/// `#{ i : |z_i| > B }`: recorded, never ranked.
	pub over_count: usize,
	/// `max_i |z_i|`, the achieved infinity norm (centered representative).
	pub max_abs: i64,
	/// Whether `z` is a fully valid signature: it satisfies the predicate and
	/// also passes the strict FIPS 204 norm check `‖z‖∞ < B`
	/// (`max_abs ≤ B − 1`). `excess_inf == 0` alone does not imply this.
	pub valid_signature: bool,
}

/// A fixed forgery instance: one ML-DSA-44 public key and one message, with
/// the challenge and empty hint that make the target commitment `w1 = 0`.
#[derive(Clone)]
pub struct ForgeryInstance {
	pk: [u8; PK],
	message: Vec<u8>,
	/// The challenge seed `c̃`.
	challenge_seed: [u8; CD],
	/// The verification hint. Empty for the fixed instance.
	hint: Polyvec<K>,
}

impl ForgeryInstance {
	/// The canonical instance: the published public key [`FORGERY_PUBLIC_KEY`]
	/// and the message [`FORGERY_MESSAGE`], with target commitment `w1 = 0`.
	pub fn fixed() -> Self {
		Self::from_public_key(*FORGERY_PUBLIC_KEY, FORGERY_MESSAGE.to_vec())
	}

	/// An instance for the given packed public key and message, with target
	/// commitment `w1 = 0` (challenge `c̃ = H(μ ‖ w1Encode(0))`, empty hint).
	/// Nothing here needs or exposes a secret.
	pub fn from_public_key(pk: [u8; PK], message: Vec<u8>) -> Self {
		let mu = message_representative(&pk, &message);
		let challenge_seed = commitment_challenge(&mu, &Polyvec::<K>::default());
		ForgeryInstance { pk, message, challenge_seed, hint: Polyvec::<K>::default() }
	}

	/// An instance with an arbitrary challenge and hint. Used by the tests to
	/// reproduce a target drawn from a genuine signature.
	pub fn with_target(
		pk: [u8; PK],
		message: Vec<u8>,
		challenge_seed: [u8; CD],
		hint: Polyvec<K>,
	) -> Self {
		ForgeryInstance { pk, message, challenge_seed, hint }
	}

	pub fn public_key(&self) -> &[u8; PK] {
		&self.pk
	}

	pub fn message(&self) -> &[u8] {
		&self.message
	}

	pub fn challenge_seed(&self) -> &[u8; CD] {
		&self.challenge_seed
	}

	/// Judge a candidate `z`: reject it unless it satisfies the ML-DSA
	/// verification predicate, otherwise score it.
	pub fn judge(&self, candidate: &Candidate) -> Result<ForgeryScore, ForgeryRejection> {
		if candidate.coeffs.len() != Z_LEN {
			return Err(ForgeryRejection::WrongLength {
				len: candidate.coeffs.len(),
				expected: Z_LEN,
			});
		}

		// The infinity norm is taken on the centered representative modulo q,
		// the canonical ML-DSA interpretation; adding q to a coefficient does
		// not change the field element and must not change the norm.
		let centered: Vec<i64> = candidate.coeffs.iter().map(|&x| center_mod_q(x)).collect();

		if !self.predicate_holds(&centered) {
			return Err(ForgeryRejection::EquationUnsatisfied);
		}
		Ok(score_centered(&centered))
	}

	/// A particular solution `z` to `Az ≡ c·2^D·t1` (mod q), found by a
	/// per-NTT-slot linear solve. It satisfies the predicate — the target high
	/// bits are zero — so it is a *valid* forgery, but a free linear solution
	/// is long: its coefficients fill `Z_q`, far over `B`. This is the easy
	/// half of the problem, handed to contestants as a baseline; the track is
	/// about shortening it. `None` if the public matrix is singular in some NTT
	/// slot (an honest key never is).
	pub fn particular_solution(&self) -> Option<Candidate> {
		let mut rho = [0u8; params::SEEDBYTES];
		let mut t1 = Polyvec::<K>::default();
		packing::unpack_pk::<K, PK>(&mut rho, &mut t1, &self.pk);

		let mut cp = Poly::default();
		poly::challenge::<TAU, CD>(&mut cp, &self.challenge_seed);
		poly::ntt(&mut cp);
		for p in t1.vec.iter_mut() {
			for c in p.coeffs_mut().iter_mut() {
				*c <<= SHIFT_D;
			}
		}
		polyvec::ntt::<K>(&mut t1);

		let mut z_ntt = Polyvec::<L>::default();
		for slot in 0..RING_DIM {
			let rows: Vec<Vec<i64>> = (0..K)
				.map(|i| {
					(0..L)
						.map(|j| {
							let mut a_ij = Poly::default();
							poly::uniform(&mut a_ij, &rho, ((i << 8) + j) as u16);
							(a_ij.coeffs()[slot] as i64).rem_euclid(Q)
						})
						.collect()
				})
				.collect();
			let rhs: Vec<i64> = (0..K)
				.map(|i| (cp.coeffs()[slot] as i64 * t1.vec[i].coeffs()[slot] as i64).rem_euclid(Q))
				.collect();
			let solution = solve_mod_q(rows, rhs)?;
			for (j, &value) in solution.iter().enumerate() {
				z_ntt.vec[j].coeffs_mut()[slot] = value as i32;
			}
		}

		let r_inv = mod_inverse_q(((1u64 << 32) % Q as u64) as i64);
		let mut coeffs = Vec::with_capacity(Z_LEN);
		for p in z_ntt.vec.iter_mut() {
			poly::invntt_tomont(p);
			for &c in p.coeffs() {
				coeffs.push(center_mod_q(c as i64 * r_inv));
			}
		}
		Some(Candidate::new(coeffs))
	}

	/// The ML-DSA verification predicate for the signature `(c̃, z, hint)`,
	/// with the strict norm check removed so an over-norm but
	/// equation-satisfying `z` is scored rather than discarded. Replicates the
	/// high-bits path of the stock verifier: `c̃ == H(μ ‖ w1Encode(UseHint(hint,
	/// Az − c·2^D·t1)))`.
	fn predicate_holds(&self, centered: &[i64]) -> bool {
		let mut rho = [0u8; params::SEEDBYTES];
		let mut t1 = Polyvec::<K>::default();
		packing::unpack_pk::<K, PK>(&mut rho, &mut t1, &self.pk);

		let mu = message_representative(&self.pk, &self.message);

		let mut cp = Poly::default();
		poly::challenge::<TAU, CD>(&mut cp, &self.challenge_seed);

		let mut z = Polyvec::<L>::default();
		for j in 0..L {
			let dst = z.vec[j].coeffs_mut();
			for i in 0..RING_DIM {
				dst[i] = centered[j * RING_DIM + i] as i32;
			}
		}
		polyvec::ntt::<L>(&mut z);

		let mut w1 = Polyvec::<K>::default();
		polyvec::matrix_pointwise_montgomery_streamed::<K, L>(&mut w1, &rho, &z);

		poly::ntt(&mut cp);
		// t1 <<= D (the crate's shiftl is crate-private; t1 is 10-bit, so this
		// stays below q and fits i32).
		for p in t1.vec.iter_mut() {
			let coeffs = p.coeffs_mut();
			for c in coeffs.iter_mut() {
				*c <<= SHIFT_D;
			}
		}
		polyvec::ntt::<K>(&mut t1);
		let t1_ntt = t1.clone();
		polyvec::pointwise_poly_montgomery::<K>(&mut t1, &cp, &t1_ntt);

		polyvec::sub::<K>(&mut w1, &t1);
		polyvec::reduce::<K>(&mut w1);
		polyvec::invntt_tomont::<K>(&mut w1);
		polyvec::caddq::<K>(&mut w1);
		polyvec::use_hint::<K, GAMMA2>(&mut w1, &self.hint);

		let recomputed = commitment_challenge(&mu, &w1);
		recomputed == self.challenge_seed
	}
}

/// `μ = CRH(H(pk) ‖ pure-domain-prefix ‖ m)`, as the stock verifier computes
/// it for the "pure" variant with no context string.
fn message_representative(pk: &[u8; PK], message: &[u8]) -> [u8; params::CRHBYTES] {
	let mut mu = [0u8; params::CRHBYTES];
	shake256(&mut mu, pk);
	let mut state = Shake256State::default();
	shake256_absorb(&mut state, &mu);
	// FIPS 204 "pure" domain prefix for an empty context: [0, 0].
	shake256_absorb(&mut state, &[0u8, 0u8]);
	shake256_absorb(&mut state, message);
	shake256_finalize(&mut state);
	shake256_squeeze(&mut mu, &mut state);
	mu
}

/// `H(μ ‖ w1Encode(w1))`, the verifier's recomputed challenge seed.
fn commitment_challenge(mu: &[u8; params::CRHBYTES], w1: &Polyvec<K>) -> [u8; CD] {
	let mut buf = [0u8; KW1];
	polyvec::pack_w1::<K, GAMMA2, KW1>(&mut buf, w1);
	let mut seed = [0u8; CD];
	let mut state = Shake256State::default();
	shake256_absorb(&mut state, mu);
	shake256_absorb(&mut state, &buf);
	shake256_finalize(&mut state);
	shake256_squeeze(&mut seed, &mut state);
	seed
}

/// Score a predicate-satisfying `z` from its centered coefficients. The
/// infinity norm is `max_abs`; `excess_inf`/`excess_l1`/`over_count` measure it
/// against `B`. `valid_signature` is the *strict* FIPS 204 check `max_abs < B`
/// (equivalently `max_abs ≤ B − 1`): `excess_inf == 0` allows `max_abs == B`,
/// which fails that check, so the two are distinct.
fn score_centered(centered: &[i64]) -> ForgeryScore {
	let max_abs = centered.iter().map(|&x| x.abs()).max().unwrap_or(0);
	ForgeryScore {
		excess_inf: centered.iter().map(|&x| (x.abs() - B).max(0)).max().unwrap_or(0),
		excess_l1: centered.iter().map(|&x| (x.abs() - B).max(0)).sum(),
		over_count: centered.iter().filter(|&&x| x.abs() > B).count(),
		max_abs,
		valid_signature: max_abs < B,
	}
}

/// Centered representative of `x` modulo `q`, in `(−q/2, q/2]`.
fn center_mod_q(x: i64) -> i64 {
	let r = x.rem_euclid(Q);
	if r > Q / 2 {
		r - Q
	} else {
		r
	}
}

/// The inverse of `a` modulo the prime `q`, by the extended Euclidean
/// algorithm. Panics if `a ≡ 0`.
fn mod_inverse_q(a: i64) -> i64 {
	let (mut t, mut new_t) = (0i64, 1i64);
	let (mut r, mut new_r) = (Q, a.rem_euclid(Q));
	while new_r != 0 {
		let quotient = r / new_r;
		(t, new_t) = (new_t, t - quotient * new_t);
		(r, new_r) = (new_r, r - quotient * new_r);
	}
	assert_eq!(r, 1, "not invertible modulo q");
	t.rem_euclid(Q)
}

/// Solve the square system `rows · x = rhs` modulo the prime `q` by Gaussian
/// elimination, returning `None` if the matrix is singular.
fn solve_mod_q(mut rows: Vec<Vec<i64>>, mut rhs: Vec<i64>) -> Option<Vec<i64>> {
	let n = rhs.len();
	for col in 0..n {
		let pivot = (col..n).find(|&r| rows[r][col].rem_euclid(Q) != 0)?;
		rows.swap(col, pivot);
		rhs.swap(col, pivot);
		let inv = mod_inverse_q(rows[col][col]);
		rows[col].iter_mut().for_each(|v| *v = *v * inv % Q);
		rhs[col] = rhs[col] * inv % Q;
		let pivot_row = rows[col].clone();
		let pivot_rhs = rhs[col];
		for (r, row) in rows.iter_mut().enumerate() {
			if r == col {
				continue;
			}
			let factor = row[col].rem_euclid(Q);
			for (value, pivot_value) in row.iter_mut().zip(&pivot_row) {
				*value = (*value - factor * pivot_value).rem_euclid(Q);
			}
			rhs[r] = (rhs[r] - factor * pivot_rhs).rem_euclid(Q);
		}
	}
	Some(rhs)
}

/// A forgery algorithm. Contestants supply their own; the host times one and
/// streams every candidate it leaves.
///
/// `step` mutates `candidate` in place and returns whether more work is
/// possible. Steps should be sized so that returning shortly after
/// `ctx.deadline` is possible; a step that returns after the deadline is
/// discarded, as in the key-recovery harness. Poll [`StepContext::should_stop`]
/// in long inner loops and return promptly: a step that ignores it is bounded
/// only by the watchdog, which abandons it and reports [`Termination::Watchdog`].
pub trait Forger: Send {
	fn name(&self) -> String;
	fn step(&mut self, candidate: &mut Candidate, ctx: &StepContext) -> Step;
}

enum Msg {
	Step {
		step: u64,
		finished_at: Instant,
		outcome: Step,
	},
	/// The forger stopped itself (deadline, cancel or `max_steps`).
	Idle,
}

/// The newest candidate a step left inside the budget, with the step that left
/// it, shared between the forger's thread and the driver.
type Counted = Arc<Mutex<Option<(u64, Arc<Candidate>)>>>;

/// Run `forger` under `budget`, starting from the all-zero candidate and
/// delivering to `on_snapshot` every candidate a step left *inside the budget*
/// (the starting candidate first, so the stream always carries something).
/// Returns the last such candidate — never one from an overrun or panicking
/// step — so a local `--z` file holds exactly what the trusted sink would keep.
///
/// The forger runs on its own thread, as in the key-recovery harness: the
/// driver waits at most `deadline + grace` for each step, and a step that
/// ignores cancellation is abandoned at the watchdog rather than hanging the
/// run. Every step's context carries `budget.cancel`, so an operator's
/// cancellation reaches a cooperative step in flight at once, and the step it
/// ends still counts if it returns in time. The clock here is a local backstop;
/// the trusted sink with its own clock decides what counts.
pub fn drive_forger<F: Forger + 'static>(
	forger: F,
	budget: &Budget,
	mut on_snapshot: impl FnMut(u64, &Candidate),
) -> (Candidate, Termination) {
	let cancel = budget.cancel.clone();
	let stop = Arc::new(AtomicBool::new(false));
	let wall = budget.wall.min(MAX_WALL);
	let grace = budget.grace.min(MAX_WALL);
	let soft_margin = budget.soft_margin.min(wall / 2);
	let max_steps = budget.max_steps;
	let started = budget.start.unwrap_or_else(Instant::now);
	let deadline = started + wall;

	on_snapshot(0, &Candidate::zeros());

	let counted: Counted = Arc::new(Mutex::new(None));
	let (tx, rx) = mpsc::sync_channel::<Msg>(STEP_BACKLOG);
	thread::spawn({
		let (cancel, stop, counted) = (cancel.clone(), stop.clone(), counted.clone());
		let mut forger = forger;
		move || {
			let mut candidate = Candidate::zeros();
			let mut step = 0u64;
			loop {
				let ctx = StepContext::new(started, deadline, soft_margin, step, stop.clone())
					.with_cancel(cancel.clone());
				if ctx.should_stop() || max_steps.is_some_and(|m| step >= m) {
					let _ = tx.send(Msg::Idle);
					return;
				}
				let outcome = forger.step(&mut candidate, &ctx);
				let finished_at = Instant::now();
				if finished_at <= deadline {
					*counted.lock().unwrap_or_else(|e| e.into_inner()) =
						Some((step, Arc::new(candidate.clone())));
				}
				if tx.send(Msg::Step { step, finished_at, outcome }).is_err() ||
					outcome == Step::Done
				{
					return;
				}
				step += 1;
			}
		}
	});

	let mut counted_steps = 0u64;
	let termination = loop {
		let wait = (deadline + grace).saturating_duration_since(Instant::now());
		match rx.recv_timeout(wait) {
			Ok(Msg::Step { step, finished_at, outcome }) => {
				if finished_at > deadline {
					break Termination::Overrun;
				}
				counted_steps += 1;
				let current = counted
					.lock()
					.unwrap_or_else(|e| e.into_inner())
					.as_ref()
					.filter(|(s, _)| *s == step)
					.map(|(_, c)| c.clone());
				if let Some(candidate) = current {
					on_snapshot(step + 1, &candidate);
				}
				if outcome == Step::Done {
					break Termination::Done;
				}
				if max_steps.is_some_and(|m| step + 1 >= m) {
					break Termination::MaxSteps;
				}
			},
			Ok(Msg::Idle) =>
				break if cancel.load(Ordering::Relaxed) {
					Termination::Cancelled
				} else if max_steps.is_some_and(|m| counted_steps >= m) {
					Termination::MaxSteps
				} else {
					Termination::Deadline
				},
			Err(RecvTimeoutError::Timeout) => break Termination::Watchdog,
			Err(RecvTimeoutError::Disconnected) => break Termination::ReducerPanicked,
		}
	};
	// Tells a step still running that the run is over: for a remote forger this
	// ends its request stream, cancelling the worker.
	stop.store(true, Ordering::Relaxed);

	let final_candidate = counted
		.lock()
		.unwrap_or_else(|e| e.into_inner())
		.take()
		.map(|(_, c)| Arc::try_unwrap(c).unwrap_or_else(|c| (*c).clone()))
		.unwrap_or_else(Candidate::zeros);
	(final_candidate, termination)
}

#[cfg(test)]
mod tests {
	use super::*;
	use qp_rusty_crystals_dilithium::{
		ml_dsa_44::Keypair, packing, poly, polyvec, SensitiveBytes32,
	};

	/// Unpack a genuine signature into its challenge seed, response `z` and
	/// hint, as the forgery instance's target.
	fn unpack_signature(sig: &[u8; p44::SIGNBYTES]) -> ([u8; CD], Candidate, Polyvec<K>) {
		let mut challenge = [0u8; CD];
		let mut z = Polyvec::<L>::default();
		let mut hint = Polyvec::<K>::default();
		assert!(packing::unpack_sig::<
			K,
			L,
			{ p44::GAMMA1 },
			{ p44::OMEGA },
			CD,
			{ p44::POLYZ_PACKEDBYTES },
			{ p44::SIGNBYTES },
		>(&mut challenge, &mut z, &mut hint, sig));
		let coeffs = z.vec.iter().flat_map(|p| p.coeffs().iter().map(|&c| c as i64)).collect();
		(challenge, Candidate::new(coeffs), hint)
	}

	#[test]
	fn judge_agrees_with_stock_verifier_on_a_real_signature() {
		let mut entropy = [7u8; 32];
		let keypair = Keypair::generate(&mut SensitiveBytes32::new(&mut entropy));
		let message = b"a genuine message";
		let signature = keypair.sign(message, None, None).unwrap();
		assert!(keypair.public().verify(message, &signature, None));

		let (challenge, z, hint) = unpack_signature(&signature);
		let instance = ForgeryInstance::with_target(
			keypair.public().to_bytes(),
			message.to_vec(),
			challenge,
			hint,
		);
		let score = instance.judge(&z).expect("real signature satisfies the predicate");
		assert_eq!(score.excess_inf, 0);
		assert_eq!(score.excess_l1, 0);
		assert_eq!(score.over_count, 0);
		assert!(score.valid_signature);
		assert!(score.max_abs < B);
	}

	#[test]
	fn fixed_instance_rejects_the_zero_vector_and_noise() {
		let instance = ForgeryInstance::fixed();
		assert_eq!(instance.judge(&Candidate::zeros()), Err(ForgeryRejection::EquationUnsatisfied),);
		let noise = Candidate::new((0..Z_LEN).map(|i| (i as i64 * 1009) % B).collect());
		assert_eq!(instance.judge(&noise), Err(ForgeryRejection::EquationUnsatisfied));
	}

	#[test]
	fn wrong_length_is_rejected() {
		let instance = ForgeryInstance::fixed();
		let short = Candidate::new(vec![0; Z_LEN - 1]);
		assert_eq!(
			instance.judge(&short),
			Err(ForgeryRejection::WrongLength { len: Z_LEN - 1, expected: Z_LEN }),
		);
	}

	#[test]
	fn fixed_instance_key_is_not_degenerate() {
		let instance = ForgeryInstance::fixed();
		let mut rho = [0u8; params::SEEDBYTES];
		let mut t1 = Polyvec::<K>::default();
		packing::unpack_pk::<K, PK>(&mut rho, &mut t1, instance.public_key());
		assert!(!polyvec::t1_is_degenerate::<K, GAMMA2>(&t1));
	}

	/// Independent schoolbook recomputation of `A·z − c·2^D·t1` over
	/// `Z_q[x]/(x^N+1)`, via the coefficient-domain matrix, to confirm a
	/// witness truly satisfies the equation without reusing the judge.
	fn equation_residual_is_zero(instance: &ForgeryInstance, candidate: &Candidate) -> bool {
		let mut rho = [0u8; params::SEEDBYTES];
		let mut t1 = Polyvec::<K>::default();
		packing::unpack_pk::<K, PK>(&mut rho, &mut t1, instance.public_key());
		let mut cp = Poly::default();
		poly::challenge::<TAU, CD>(&mut cp, instance.challenge_seed());

		let r_inv = mod_inverse_q(((1u64 << 32) % Q as u64) as i64);
		let coeff_matrix = |i: usize, j: usize| -> Vec<i64> {
			let mut aij = Poly::default();
			poly::uniform(&mut aij, &rho, ((i << 8) + j) as u16);
			poly::invntt_tomont(&mut aij);
			aij.coeffs().iter().map(|&c| (c as i64 * r_inv).rem_euclid(Q)).collect()
		};
		let negacyclic = |lhs: &[i64], rhs: &[i64]| -> Vec<i64> {
			let mut out = vec![0i128; RING_DIM];
			for (a_idx, &av) in lhs.iter().enumerate() {
				for (b_idx, &bv) in rhs.iter().enumerate() {
					let k = a_idx + b_idx;
					let term = av as i128 * bv as i128;
					if k < RING_DIM {
						out[k] += term;
					} else {
						out[k - RING_DIM] -= term;
					}
				}
			}
			out.iter().map(|&v| v.rem_euclid(Q as i128) as i64).collect()
		};

		let c2d: Vec<i64> = cp
			.coeffs()
			.iter()
			.map(|&c| (c as i64 * (1i64 << params::D)).rem_euclid(Q))
			.collect();
		for i in 0..K {
			let mut acc = vec![0i128; RING_DIM];
			for j in 0..L {
				let z_j = &candidate.coeffs[j * RING_DIM..(j + 1) * RING_DIM];
				for (k, v) in negacyclic(&coeff_matrix(i, j), z_j).iter().enumerate() {
					acc[k] += *v as i128;
				}
			}
			let t1_i: Vec<i64> = t1.vec[i].coeffs().iter().map(|&c| c as i64).collect();
			for (k, v) in negacyclic(&c2d, &t1_i).iter().enumerate() {
				acc[k] -= *v as i128;
			}
			if acc.iter().any(|&v| v.rem_euclid(Q as i128) != 0) {
				return false;
			}
		}
		true
	}

	#[test]
	fn particular_solution_is_a_valid_but_over_norm_forgery() {
		let instance = ForgeryInstance::fixed();
		let witness = instance.particular_solution().expect("honest key is non-singular");
		assert!(equation_residual_is_zero(&instance, &witness));
		let score = instance
			.judge(&witness)
			.expect("the particular solution satisfies the predicate");
		assert!(score.max_abs > B, "a free linear solve is long: {}", score.max_abs);
		assert!(score.excess_inf > 0);
		assert_eq!(score.excess_inf, score.max_abs - B);
		assert!(!score.valid_signature);
		assert!(score.over_count > 0);
	}

	#[test]
	fn magnitude_b_fails_the_strict_norm_while_b_minus_one_passes() {
		assert_eq!(B, GAMMA1 - BETA);

		let at_bound = score_centered(&[B, 0, -3]);
		assert_eq!(at_bound.max_abs, B);
		assert_eq!(at_bound.excess_inf, 0, "|z_i| == B is zero excess");
		assert!(!at_bound.valid_signature, "but |z_i| == B is not a valid signature");

		let just_inside = score_centered(&[B - 1, -(B - 1)]);
		assert_eq!(just_inside.max_abs, B - 1);
		assert_eq!(just_inside.excess_inf, 0);
		assert!(just_inside.valid_signature);

		let over = score_centered(&[-(B + 5), B + 2, 4]);
		assert_eq!(over.excess_inf, 5);
		assert_eq!(over.excess_l1, 7);
		assert_eq!(over.over_count, 2);
		assert!(!over.valid_signature);
	}

	#[test]
	fn candidate_binary_round_trip() {
		let candidate = Candidate::new((0..Z_LEN).map(|i| i as i64 - 500).collect());
		let mut bytes = Vec::new();
		candidate.write_binary(&mut bytes).unwrap();
		assert!(bytes.len() <= Candidate::max_binary_len(Z_LEN));
		let decoded = Candidate::read_binary(std::io::Cursor::new(&bytes), Z_LEN).unwrap();
		assert_eq!(candidate, decoded);
		assert!(Candidate::read_binary(std::io::Cursor::new(&bytes), Z_LEN - 1).is_err());
	}

	/// Sets every coefficient to `fill` on the given step, in time or late.
	struct FillOnStep {
		at_step: u64,
		fill: i64,
		sleep: std::time::Duration,
	}

	impl Forger for FillOnStep {
		fn name(&self) -> String {
			"fill-on-step".into()
		}

		fn step(&mut self, candidate: &mut Candidate, ctx: &StepContext) -> Step {
			if ctx.step == self.at_step {
				std::thread::sleep(self.sleep);
				candidate.coeffs.iter_mut().for_each(|c| *c = self.fill);
			}
			Step::Continue
		}
	}

	fn budget(wall: std::time::Duration, grace: std::time::Duration) -> Budget {
		let mut budget = Budget::new(wall);
		budget.start = Some(Instant::now());
		budget.grace = grace;
		budget
	}

	#[test]
	fn an_overrun_step_is_not_handed_back() {
		use std::time::Duration;
		let in_time = FillOnStep { at_step: 0, fill: 7, sleep: Duration::ZERO };
		let (counted, _) = drive_forger(
			in_time,
			&budget(Duration::from_millis(80), Duration::from_secs(5)),
			|_, _| {},
		);
		assert!(counted.coeffs.iter().all(|&c| c == 7));

		let overruns = FillOnStep { at_step: 1, fill: 9, sleep: Duration::from_millis(400) };
		let (handed_back, termination) = drive_forger(
			overruns,
			&budget(Duration::from_millis(80), Duration::from_secs(5)),
			|_, _| {},
		);
		assert_eq!(termination, Termination::Overrun);
		assert!(
			handed_back.coeffs.iter().all(|&c| c == 0),
			"the out-of-budget mutation must not be scored"
		);
	}

	/// Fills the candidate, then waits to be cancelled.
	struct FillThenWait;

	impl Forger for FillThenWait {
		fn name(&self) -> String {
			"fill-then-wait".into()
		}

		fn step(&mut self, candidate: &mut Candidate, ctx: &StepContext) -> Step {
			candidate.coeffs.iter_mut().for_each(|c| *c = 5);
			while !ctx.cancelled() {
				thread::sleep(std::time::Duration::from_millis(1));
			}
			Step::Continue
		}
	}

	#[test]
	fn an_operator_cancel_ends_a_cooperative_step_at_once() {
		use std::time::Duration;
		let budget = budget(Duration::from_secs(10), Duration::from_secs(5));
		thread::spawn({
			let cancel = budget.cancel.clone();
			move || {
				thread::sleep(Duration::from_millis(50));
				cancel.store(true, Ordering::Relaxed);
			}
		});
		let t = Instant::now();
		let (candidate, termination) = drive_forger(FillThenWait, &budget, |_, _| {});
		assert_eq!(termination, Termination::Cancelled);
		assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
		assert!(candidate.coeffs.iter().all(|&c| c == 5), "the step the cancel ended still counts");
	}

	/// A step that ignores cancellation and blocks forever.
	struct Blocks;

	impl Forger for Blocks {
		fn name(&self) -> String {
			"blocks".into()
		}

		fn step(&mut self, _: &mut Candidate, _: &StepContext) -> Step {
			std::thread::sleep(std::time::Duration::from_secs(30));
			Step::Continue
		}
	}

	#[test]
	fn the_watchdog_ends_a_wedged_step() {
		use std::time::Duration;
		let (candidate, termination) = drive_forger(
			Blocks,
			&budget(Duration::from_millis(80), Duration::from_millis(120)),
			|_, _| {},
		);
		assert_eq!(termination, Termination::Watchdog);
		assert!(candidate.coeffs.iter().all(|&c| c == 0));
	}
}
