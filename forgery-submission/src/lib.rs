//! Forgery-track submission.
//!
//! For any chosen high-bits bucket vector `w1`, the challenge seed is
//! `c~ = H(mu || w1Encode(w1))` and `c = SampleInBall(c~)`. Putting `w` at
//! the bucket centre of `w1` makes the verification equation
//! `A z = c * 2^D * t1 + w` a square linear system over Z_q, invertible in
//! the NTT domain slot by slot. Its unique solution `z` satisfies the
//! verifier's high-bits predicate with an empty hint. Different `w1` give
//! independent-looking `z`; the forger searches over `w1` for the smallest
//! infinity norm of `z`.

mod crypto;

use crypto::*;
use qp_rusty_crystals_lattice_attack::{
	forgery::{Candidate, Forger, ForgeryInstance, FORGERY_MESSAGE},
	Step, StepContext,
};
use std::{
	sync::atomic::{AtomicU64, Ordering},
	time::{Duration, Instant},
};

pub fn forger(instance: &ForgeryInstance) -> impl Forger {
	ForgerImpl::new(instance)
}

struct Precomp {
	mu: [u8; 64],
	inv: Vec<Option<[[i64; 4]; 4]>>,
	t1s_hat: [[i64; N]; K],
}

impl Precomp {
	/// Infinity norm of the `z` solving the verification equation for the
	/// bucket vector `w1` (bucket centres, empty hint).
	fn solve_max(&self, w1: &[[u8; N]; K]) -> i64 {
		if self.inv.iter().any(|m| m.is_none()) {
			return i64::MAX;
		}
		let packed = pack_w1(w1);
		let mut challenge = [0u8; CD];
		shake256(&[&self.mu, &packed], &mut challenge);
		let mut c_hat = challenge_poly(&challenge);
		ntt(&mut c_hat);
		let mut w_hat = [[0i64; N]; K];
		for i in 0..K {
			let mut p = [0i64; N];
			for r in 0..N {
				p[r] = (w1[i][r] as i64) * (2 * GAMMA2);
			}
			ntt(&mut p);
			w_hat[i] = p;
		}
		let mut z_hat = [[0i64; N]; L];
		for s in 0..N {
			let inv = self.inv[s].as_ref().unwrap();
			let mut rhs = [0i64; K];
			for i in 0..K {
				rhs[i] = (c_hat[s] * self.t1s_hat[i][s] + w_hat[i][s]).rem_euclid(Q);
			}
			for j in 0..L {
				let mut acc = 0i64;
				for i in 0..K {
					acc += inv[j][i] * rhs[i];
				}
				z_hat[j][s] = acc.rem_euclid(Q);
			}
		}
		let mut mmax = 0i64;
		for j in 0..L {
			let mut p = z_hat[j];
			intt(&mut p);
			for r in 0..N {
				let v = center(p[r]).abs();
				if v > mmax {
					mmax = v;
				}
			}
		}
		mmax
	}

	fn candidate(&self, w1: &[[u8; N]; K]) -> Candidate {
		if self.inv.iter().any(|m| m.is_none()) {
			return Candidate::zeros();
		}
		let packed = pack_w1(w1);
		let mut challenge = [0u8; CD];
		shake256(&[&self.mu, &packed], &mut challenge);
		let mut c_hat = challenge_poly(&challenge);
		ntt(&mut c_hat);
		let mut w_hat = [[0i64; N]; K];
		for i in 0..K {
			let mut p = [0i64; N];
			for r in 0..N {
				p[r] = (w1[i][r] as i64) * (2 * GAMMA2);
			}
			ntt(&mut p);
			w_hat[i] = p;
		}
		let mut z_hat = [[0i64; N]; L];
		for s in 0..N {
			let inv = self.inv[s].as_ref().unwrap();
			let mut rhs = [0i64; K];
			for i in 0..K {
				rhs[i] = (c_hat[s] * self.t1s_hat[i][s] + w_hat[i][s]).rem_euclid(Q);
			}
			for j in 0..L {
				let mut acc = 0i64;
				for i in 0..K {
					acc += inv[j][i] * rhs[i];
				}
				z_hat[j][s] = acc.rem_euclid(Q);
			}
		}
		let mut coeffs = Vec::with_capacity(L * N);
		for j in 0..L {
			let mut p = z_hat[j];
			intt(&mut p);
			for r in 0..N {
				coeffs.push(center(p[r]));
			}
		}
		Candidate::new(coeffs, challenge, vec![0u8; K * N])
	}
}

struct ForgerImpl {
	pre: Precomp,
	best_max: i64,
	best_w1: [[u8; N]; K],
	have_best: bool,
	rng: u64,
	trials: AtomicU64,
}

#[inline]
fn next_u64(x: &mut u64) -> u64 {
	let mut v = *x;
	v ^= v << 13;
	v ^= v >> 7;
	v ^= v << 17;
	*x = v;
	v
}

const SLICE: Duration = Duration::from_millis(1000);

impl ForgerImpl {
	fn new(instance: &ForgeryInstance) -> Self {
		let pk = instance.public_key();
		let (rho, t1) = unpack_pk(pk);
		let mu = message_representative(pk, instance.message());
		let a = expand_a(&rho);
		let mut inv = Vec::with_capacity(N);
		for slot in 0..N {
			let mut m = [[0i64; 4]; 4];
			for i in 0..K {
				for j in 0..L {
					m[i][j] = a[i][j][slot].rem_euclid(Q);
				}
			}
			inv.push(invert_4x4(&m));
		}
		let mut t1s_hat = [[0i64; N]; K];
		for i in 0..K {
			let mut p = [0i64; N];
			for r in 0..N {
				p[r] = (t1[i][r] << D).rem_euclid(Q);
			}
			ntt(&mut p);
			for r in 0..N {
				t1s_hat[i][r] = p[r].rem_euclid(Q);
			}
		}
		let mut seed = 0x9E37_79B9_7F4A_7C15u64;
		for &b in pk {
			seed = seed.rotate_left(9) ^ (b as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9);
		}
		if seed == 0 {
			seed = 1;
		}
		ForgerImpl {
			pre: Precomp { mu, inv, t1s_hat },
			best_max: i64::MAX,
			best_w1: [[0u8; N]; K],
			have_best: false,
			rng: seed,
			trials: AtomicU64::new(0),
		}
	}

	fn seed_next(&mut self, tid: u64) -> u64 {
		let a = next_u64(&mut self.rng);
		let b = next_u64(&mut self.rng);
		let c = tid.wrapping_mul(0xD1B5_4A32_D192_ED03);
		let mut s = a ^ b.rotate_left(17) ^ c ^ (self.trials.load(Ordering::Relaxed) << 1);
		if s == 0 {
			s = 1;
		}
		s
	}
}

impl Forger for ForgerImpl {
	fn name(&self) -> String {
		"bucket-search-w1".to_string()
	}

	fn step(&mut self, candidate: &mut Candidate, ctx: &StepContext) -> Step {
		let threads = std::thread::available_parallelism()
			.map(|n| n.get())
			.unwrap_or(1)
			.clamp(1, 8);
		let slice = if ctx.remaining() < SLICE * 2 { ctx.remaining() } else { SLICE };
		let seeds: Vec<u64> = (0..threads).map(|t| self.seed_next(t as u64)).collect();
		let pre = &self.pre;
		let started = Instant::now();
		let results: Vec<(i64, [[u8; N]; K], u64)> = std::thread::scope(|scope| {
			let mut handles = Vec::with_capacity(threads);
			for &seed in &seeds {
				handles.push(scope.spawn(move || {
					let mut rng = seed | 1;
					let mut best = (i64::MAX, [[0u8; N]; K]);
					let mut w1 = [[0u8; N]; K];
					let mut count = 0u64;
					while started.elapsed() < slice && !ctx.should_stop() {
						for p in 0..K {
							for r in 0..N {
								w1[p][r] = (next_u64(&mut rng) % 44) as u8;
							}
						}
						let mmax = pre.solve_max(&w1);
						if mmax < best.0 {
							best.0 = mmax;
							best.1 = w1;
						}
						count += 1;
						if count & 255 == 0 && started.elapsed() >= slice {
							break;
						}
					}
					(best.0, best.1, count)
				}));
			}
			handles.into_iter().map(|h| h.join().expect("search thread")).collect()
		});
		for (mmax, w1, count) in results {
			self.trials.fetch_add(count, Ordering::Relaxed);
			if mmax < self.best_max {
				self.best_max = mmax;
				self.best_w1 = w1;
				self.have_best = true;
			}
		}
		if self.have_best {
			*candidate = self.pre.candidate(&self.best_w1);
		}
		if ctx.should_stop() {
			Step::Done
		} else {
			Step::Continue
		}
	}
}

const _: &[u8] = FORGERY_MESSAGE;
