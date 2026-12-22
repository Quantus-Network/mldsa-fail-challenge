//! Forgery-track submission using a fixed SHAKE prefix.
//!
//! The commitment input is `mu || w1Encode(w1)` (832 bytes = 6 full SHAKE256
//! blocks + 16 tail bytes). Keep the first 752 packed bytes fixed (all zero
//! buckets) and vary only the last 16 bytes, which carry coefficients 235..255
//! of the last polynomial. The SHAKE256 state after the first six blocks is
//! cached; each candidate then needs one final permutation instead of seven.
//!
//! The challenge still changes unpredictably with the 16-byte tail, so its
//! SampleInBall polynomial and the solution z are effectively fresh. Only one
//! of the four w polynomials is nonzero in the NTT solve.

mod crypto;

use crypto::*;
use qp_rusty_crystals_lattice_attack::{
	forgery::{Candidate, Forger, ForgeryInstance, FORGERY_MESSAGE},
	Step, StepContext,
};
use std::time::{Duration, Instant};

pub fn forger(instance: &ForgeryInstance) -> impl Forger {
	ForgerImpl::new(instance)
}

const TAIL_VALS: usize = 21;

struct Precomp {
	prefix: Shake,
	inv: Vec<Option<[[i64; 4]; 4]>>,
	// inv * t1s_hat per slot (4xN) and the inv column multiplying w3 (4xN)
	m_t1: [[i64; N]; L],
	inv3: [[i64; N]; L],
}

impl Precomp {
	#[inline]
	fn make_tail(v: &[u8; TAIL_VALS]) -> [u8; 16] {
		let mut t = [0u8; 16];
		// group 58: fixed coeffs 232..234 are zero, variable coeff 235 is v0.
		t[0] = v[0] << 2;
		for g in 0..5 {
			let a0 = v[1 + 4 * g];
			let a1 = v[2 + 4 * g];
			let a2 = v[3 + 4 * g];
			let a3 = v[4 + 4 * g];
			t[1 + 3 * g] = a0 | (a1 << 6);
			t[2 + 3 * g] = (a1 >> 2) | (a2 << 4);
			t[3 + 3 * g] = (a2 >> 4) | (a3 << 2);
		}
		t
	}

	#[inline]
	fn write_w_poly3(v: &[u8; TAIL_VALS]) -> [i64; N] {
		let mut p = [0i64; N];
		for i in 0..TAIL_VALS {
			p[235 + i] = (v[i] as i64) * (2 * GAMMA2);
		}
		p
	}

	fn solve_max(&self, v: &[u8; TAIL_VALS]) -> i64 {
		if self.inv.iter().any(|m| m.is_none()) {
			return i64::MAX;
		}
		let tail = Self::make_tail(v);
		let mut sh = self.prefix.clone();
		sh.absorb(&tail);
		sh.finalize();
		let mut challenge = [0u8; CD];
		sh.squeeze(&mut challenge);
		let mut c_hat = challenge_poly(&challenge);
		ntt(&mut c_hat);
		let mut w3 = Self::write_w_poly3(v);
		ntt(&mut w3);
		let mut z_hat = [[0i64; N]; L];
		for s in 0..N {
			let c = c_hat[s].rem_euclid(Q);
			let wv = w3[s].rem_euclid(Q);
			for j in 0..L {
				z_hat[j][s] = (c * self.m_t1[j][s] + wv * self.inv3[j][s]).rem_euclid(Q);
			}
		}
		let mut mmax = 0i64;
		for j in 0..L {
			let mut p = z_hat[j];
			intt(&mut p);
			for r in 0..N {
				let val = center(p[r]).abs();
				if val > mmax {
					mmax = val;
				}
			}
		}
		mmax
	}

	fn candidate(&self, v: &[u8; TAIL_VALS]) -> Candidate {
		if self.inv.iter().any(|m| m.is_none()) {
			return Candidate::zeros();
		}
		let tail = Self::make_tail(v);
		let mut sh = self.prefix.clone();
		sh.absorb(&tail);
		sh.finalize();
		let mut challenge = [0u8; CD];
		sh.squeeze(&mut challenge);
		let mut c_hat = challenge_poly(&challenge);
		ntt(&mut c_hat);
		let mut w3 = Self::write_w_poly3(v);
		ntt(&mut w3);
		let mut z_hat = [[0i64; N]; L];
		for s in 0..N {
			let c = c_hat[s].rem_euclid(Q);
			let wv = w3[s].rem_euclid(Q);
			for j in 0..L {
				z_hat[j][s] = (c * self.m_t1[j][s] + wv * self.inv3[j][s]).rem_euclid(Q);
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
	best_v: [u8; TAIL_VALS],
	have_best: bool,
	rng: u64,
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
		let mut m_t1 = [[0i64; N]; L];
		let mut inv3 = [[0i64; N]; L];
		for s in 0..N {
			if let Some(inv) = &inv[s] {
				for j in 0..L {
					let mut acc = 0i64;
					for i in 0..K {
						acc += inv[j][i] * t1s_hat[i][s];
					}
					m_t1[j][s] = acc.rem_euclid(Q);
					inv3[j][s] = inv[j][3];
				}
			}
		}
		// Cache the SHAKE256 state after mu || 752 zero packed bytes.
		let mut prefix = Shake::new(136);
		prefix.absorb(&mu);
		let zeros = [0u8; 752];
		prefix.absorb(&zeros);
		let mut seed = 0x9E37_79B9_7F4A_7C15u64;
		for &b in pk {
			seed = seed.rotate_left(9) ^ (b as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9);
		}
		if seed == 0 {
			seed = 1;
		}
		ForgerImpl {
			pre: Precomp { prefix, inv, m_t1, inv3 },
			best_max: i64::MAX,
			best_v: [0u8; TAIL_VALS],
			have_best: false,
			rng: seed,
		}
	}

	fn seed_next(&mut self, tid: u64) -> u64 {
		let a = next_u64(&mut self.rng);
		let b = next_u64(&mut self.rng);
		let mut s = a ^ b.rotate_left(17) ^ tid.wrapping_mul(0xD1B5_4A32_D192_ED03);
		if s == 0 {
			s = 1;
		}
		s
	}
}

impl Forger for ForgerImpl {
	fn name(&self) -> String {
		"cached-shake-tail-search".to_string()
	}

	fn step(&mut self, candidate: &mut Candidate, ctx: &StepContext) -> Step {
		let threads =
			std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).clamp(1, 8);
		let slice = if ctx.remaining() < SLICE * 2 { ctx.remaining() } else { SLICE };
		let seeds: Vec<u64> = (0..threads).map(|t| self.seed_next(t as u64)).collect();
		let pre = &self.pre;
		let started = Instant::now();
		let results: Vec<(i64, [u8; TAIL_VALS], u64)> = std::thread::scope(|scope| {
			let mut handles = Vec::with_capacity(threads);
			for &seed in &seeds {
				handles.push(scope.spawn(move || {
					let mut rng = seed | 1;
					let mut best = (i64::MAX, [0u8; TAIL_VALS]);
					let mut v = [0u8; TAIL_VALS];
					let mut count = 0u64;
					while started.elapsed() < slice && !ctx.should_stop() {
						let mut bits = next_u64(&mut rng);
						for i in 0..TAIL_VALS {
							if i % 4 == 0 && i > 0 {
								bits = next_u64(&mut rng);
							}
							v[i] = ((bits >> ((i % 4) * 16)) % 44) as u8;
						}
						let mmax = pre.solve_max(&v);
						if mmax < best.0 {
							best.0 = mmax;
							best.1 = v;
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
		for (mmax, v, _count) in results {
			if mmax < self.best_max {
				self.best_max = mmax;
				self.best_v = v;
				self.have_best = true;
			}
		}
		if self.have_best {
			*candidate = self.pre.candidate(&self.best_v);
		}
		if ctx.should_stop() {
			Step::Done
		} else {
			Step::Continue
		}
	}
}

const _: &[u8] = FORGERY_MESSAGE;
