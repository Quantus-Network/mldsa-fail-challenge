//! Forgery-track submission using cached SHAKE prefixes and low-bit reuse.
//!
//! The commitment input is `mu || w1Encode(w1)` (832 bytes = 6 full SHAKE256
//! blocks + 16 tail bytes). Keep the first 752 packed bytes fixed (bucket 0)
//! and vary only the last 16 bytes, which carry coefficients 235..255 of the
//! last polynomial. The SHAKE256 state after the first six blocks is cached;
//! each challenge then needs one final permutation instead of seven.
//!
//! For a fixed `w1` and challenge, the low bits of `w` inside each bucket are
//! still free. Varying them in the last polynomial gives many independent
//! candidate `z` vectors for one challenge, each costing one polynomial NTT
//! plus the solve. A candidate is rejected after the first output polynomial
//! leaves the 256 coefficients to check; almost all candidates stop there.

mod crypto;
mod simd;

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
const DELTAS_PER_CHALLENGE: usize = 64;
const DELTA_MASK: u64 = (1 << 17) - 1;
const DELTA_BIAS: i64 = 65536;

struct Precomp {
	prefix: Shake,
	inv: Vec<Option<[[i64; 4]; 4]>>,
	m_t1: [[i64; N]; L],
	inv3: [[i64; N]; L],
	inv3_mont: [[i64; N]; L],
}

impl Precomp {
	#[inline]
	fn make_tail(v: &[u8; TAIL_VALS]) -> [u8; 16] {
		let mut t = [0u8; 16];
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
	fn challenge_from_tail(&self, tail: &[u8; 16]) -> ([i64; N], [u8; CD]) {
		let mut sh = self.prefix.clone();
		sh.absorb(tail);
		sh.finalize();
		let mut challenge = [0u8; CD];
		sh.squeeze(&mut challenge);
		let mut c_hat = challenge_poly(&challenge);
		ntt(&mut c_hat);
		(c_hat, challenge)
	}

	fn c_mt1_from_hat(&self, c_hat: &[i64; N]) -> [[i64; N]; L] {
		let mut out = [[0i64; N]; L];
		for s in 0..N {
			let c = c_hat[s].rem_euclid(Q);
			for j in 0..L {
				out[j][s] = (c * self.m_t1[j][s]).rem_euclid(Q);
			}
		}
		out
	}

	/// Evaluate one low-bit sample `w3` with the fixed challenge `c_hat`.
	/// Stops after the first polynomial if it cannot beat `threshold`.
	fn solve_delta(&self, c_hat: &[i64; N], w3: &[i64; N], threshold: i64) -> i64 {
		let mut w3h = *w3;
		ntt(&mut w3h);
		let mut p = [0i64; N];
		let mut mmax = 0i64;
		for j in 0..L {
			for s in 0..N {
				p[s] = (c_hat[s] * self.m_t1[j][s] + w3h[s] * self.inv3[j][s]).rem_euclid(Q);
			}
			intt(&mut p);
			for r in 0..N {
				let val = center(p[r]).abs();
				if val > mmax {
					mmax = val;
				}
			}
			if mmax > threshold {
				return mmax;
			}
		}
		mmax
	}

	fn candidate(&self, v: &[u8; TAIL_VALS], w3: &[i64; N]) -> Candidate {
		if self.inv.iter().any(|m| m.is_none()) {
			return Candidate::zeros();
		}
		let tail = Self::make_tail(v);
		let (c_hat, challenge) = self.challenge_from_tail(&tail);
		let mut w3h = *w3;
		ntt(&mut w3h);
		let mut coeffs = Vec::with_capacity(L * N);
		for j in 0..L {
			let mut p = [0i64; N];
			for s in 0..N {
				p[s] = (c_hat[s] * self.m_t1[j][s] + w3h[s] * self.inv3[j][s]).rem_euclid(Q);
			}
			intt(&mut p);
			for r in 0..N {
				coeffs.push(center(p[r]));
			}
		}
		Candidate::new(coeffs, challenge, vec![0u8; K * N])
	}
}

fn simd_solve_selftest(pre: &Precomp) -> bool {
	let mut v = [0u8; TAIL_VALS];
	for i in 0..TAIL_VALS {
		v[i] = ((i * 7 + 3) % 44) as u8;
	}
	let tail = Precomp::make_tail(&v);
	let (c_hat, _challenge) = pre.challenge_from_tail(&tail);
	let mut w3 = [0i64; N];
	for r in 0..N {
		w3[r] = (((r as i64) * 1234567 + 89) % (Q - 1)) + 1;
	}
	let scalar_max = pre.solve_delta(&c_hat, &w3, i64::MAX);
	let c_mt1 = pre.c_mt1_from_hat(&c_hat);
	let vec_max = unsafe { simd::test_fixed_w(&c_mt1, &pre.inv3_mont, &w3) };
	scalar_max == vec_max
}

struct ForgerImpl {
	pre: Precomp,
	best_max: i64,
	best_v: [u8; TAIL_VALS],
	best_w3: [i64; N],
	have_best: bool,
	rng: u64,
	use_simd: bool,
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
		let r_mod = ((1i64 << 32) % Q) as i128;
		let mut inv3_mont = [[0i64; N]; L];
		for j in 0..L {
			for s in 0..N {
				inv3_mont[j][s] = ((inv3[j][s] as i128 * r_mod) % Q as i128) as i64;
			}
		}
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
		let pre = Precomp { prefix, inv, m_t1, inv3, inv3_mont };
		let avail = simd::available();
		let prim_ok = avail && unsafe { simd::selftest() };
		let solve_ok = prim_ok && simd_solve_selftest(&pre);
		let use_simd = solve_ok;
		eprintln!(
			"[forger] avx512_available={avail} primitives_ok={prim_ok} solve_ok={solve_ok} use_simd={use_simd}"
		);
		ForgerImpl {
			pre,
			best_max: i64::MAX,
			best_v: [0u8; TAIL_VALS],
			best_w3: [0i64; N],
			have_best: false,
			rng: seed,
			use_simd,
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
		"cached-shake-bucket-search".to_string()
	}

	fn step(&mut self, candidate: &mut Candidate, ctx: &StepContext) -> Step {
		let threads =
			std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).clamp(1, 8);
		let slice = if ctx.remaining() < SLICE * 2 { ctx.remaining() } else { SLICE };
		let seeds: Vec<u64> = (0..threads).map(|t| self.seed_next(t as u64)).collect();
		let pre = &self.pre;
		let use_simd = self.use_simd;
		let started = Instant::now();
		let results: Vec<(i64, [u8; TAIL_VALS], [i64; N], u64)> = std::thread::scope(|scope| {
			let mut handles = Vec::with_capacity(threads);
			for &seed in &seeds {
				handles.push(scope.spawn(move || {
					let mut rng = seed | 1;
					let mut best_max = i64::MAX;
					let mut best_v = [0u8; TAIL_VALS];
					let mut best_w3 = [0i64; N];
					let mut v = [0u8; TAIL_VALS];
					let mut w3 = [0i64; N];
					let mut count = 0u64;
					let mut brng = if use_simd {
						let mut s = [0u64; 8];
						for x in s.iter_mut() {
							*x = next_u64(&mut rng);
						}
						Some(simd::new_rng(s))
					} else {
						None
					};
					'outer: while started.elapsed() < slice && !ctx.should_stop() {
						let mut bits = next_u64(&mut rng);
						for i in 0..TAIL_VALS {
							if i % 4 == 0 && i > 0 {
								bits = next_u64(&mut rng);
							}
							v[i] = ((bits >> ((i % 4) * 16)) % 44) as u8;
						}
						let tail = Precomp::make_tail(&v);
						let (c_hat, _challenge) = pre.challenge_from_tail(&tail);
						if use_simd {
							let c_mt1 = pre.c_mt1_from_hat(&c_hat);
							for _ in 0..(DELTAS_PER_CHALLENGE / 8) {
								let br = brng.as_mut().expect("batch rng");
								let new_best = unsafe {
									simd::eval_batch(
										&c_mt1,
										&pre.inv3_mont,
										&v,
										br,
										best_max,
										&mut best_w3,
									)
								};
								count += 8;
								if new_best < best_max {
									best_max = new_best;
									best_v = v;
								}
								if started.elapsed() >= slice || ctx.should_stop() {
									break 'outer;
								}
							}
						} else {
							for _ in 0..DELTAS_PER_CHALLENGE {
								let mut b = next_u64(&mut rng);
								let mut bi = 0u32;
								for r in 0..235 {
									if bi == 3 {
										b = next_u64(&mut rng);
										bi = 0;
									}
									let delta = ((b >> (17 * bi)) & DELTA_MASK) as i64 - DELTA_BIAS;
									bi += 1;
									w3[r] = if delta < 0 { delta + Q } else { delta };
								}
								for r in 235..N {
									if bi == 3 {
										b = next_u64(&mut rng);
										bi = 0;
									}
									let delta = ((b >> (17 * bi)) & DELTA_MASK) as i64 - DELTA_BIAS;
									bi += 1;
									let center = (v[r - 235] as i64) * (2 * GAMMA2);
									let w = center + delta;
									w3[r] = if w < 0 { w + Q } else { w };
								}
								let mmax = pre.solve_delta(&c_hat, &w3, best_max);
								count += 1;
								if mmax < best_max {
									best_max = mmax;
									best_v = v;
									best_w3 = w3;
								}
								if started.elapsed() >= slice || ctx.should_stop() {
									break 'outer;
								}
							}
						}
					}
					(best_max, best_v, best_w3, count)
				}));
			}
			handles.into_iter().map(|h| h.join().expect("search thread")).collect()
		});
		for (mmax, v, w3, _count) in results {
			if mmax < self.best_max {
				self.best_max = mmax;
				self.best_v = v;
				self.best_w3 = w3;
				self.have_best = true;
			}
		}
		if self.have_best {
			*candidate = self.pre.candidate(&self.best_v, &self.best_w3);
		}
		if ctx.should_stop() {
			Step::Done
		} else {
			Step::Continue
		}
	}
}

const _: &[u8] = FORGERY_MESSAGE;
