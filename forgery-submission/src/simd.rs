//! Optional AVX2 batch path for four low-bit candidates at once.
//! Falls back to the scalar forger when the CPU/target lacks AVX2.

#[cfg(target_arch = "x86_64")]
use crate::crypto::{GAMMA2, L, N, Q, Q_INV, ZETAS};
#[cfg(not(target_arch = "x86_64"))]
use crate::crypto::{L, N};

#[cfg(target_arch = "x86_64")]
pub struct BatchRng {
	state: std::arch::x86_64::__m256i,
}

#[cfg(not(target_arch = "x86_64"))]
pub struct BatchRng;

#[cfg(target_arch = "x86_64")]
pub fn available() -> bool {
	std::is_x86_feature_detected!("avx2")
}

#[cfg(not(target_arch = "x86_64"))]
pub fn available() -> bool {
	false
}

#[cfg(target_arch = "x86_64")]
pub fn new_rng(seeds: [u64; 4]) -> BatchRng {
	use std::arch::x86_64::*;
	unsafe {
		let arr: [i64; 4] = std::array::from_fn(|i| seeds[i] as i64);
		BatchRng { state: _mm256_loadu_si256(arr.as_ptr() as *const __m256i) }
	}
}

#[cfg(not(target_arch = "x86_64"))]
pub fn new_rng(_seeds: [u64; 4]) -> BatchRng {
	BatchRng
}

#[cfg(target_arch = "x86_64")]
mod imp {
	use super::*;
	use std::arch::x86_64::*;

	type V4 = __m256i;

	#[inline(always)]
	unsafe fn set1(x: i64) -> V4 {
		_mm256_set1_epi64x(x)
	}

	#[inline(always)]
	unsafe fn sign_extend_low32(x: V4) -> V4 {
		let low = _mm256_and_si256(x, _mm256_set1_epi64x(0xffff_ffffu64 as i64));
		let sh = _mm256_slli_epi64::<32>(x);
		let sign = _mm256_srai_epi32::<31>(sh);
		_mm256_or_si256(low, sign)
	}

	#[inline(always)]
	unsafe fn mont_reduce(a: V4) -> V4 {
		let prod = _mm256_mul_epi32(a, set1(Q_INV as i64));
		let t = sign_extend_low32(prod);
		let tq = _mm256_mul_epi32(t, set1(Q));
		let diff = _mm256_sub_epi64(a, tq);
		let shifted = _mm256_srli_epi64::<32>(diff);
		let sign = _mm256_srai_epi32::<31>(diff);
		let sign_high = _mm256_and_si256(sign, _mm256_set1_epi64x(0xffff_ffff_0000_0000u64 as i64));
		_mm256_or_si256(shifted, sign_high)
	}

	#[inline(always)]
	unsafe fn mul_mont(a: V4, b: V4) -> V4 {
		mont_reduce(_mm256_mul_epi32(a, b))
	}

	#[inline(always)]
	unsafe fn add_if(mask: V4, a: V4, b: V4) -> V4 {
		_mm256_blendv_epi8(a, _mm256_add_epi64(a, b), mask)
	}

	#[inline(always)]
	unsafe fn sub_if(mask: V4, a: V4, b: V4) -> V4 {
		_mm256_blendv_epi8(a, _mm256_sub_epi64(a, b), mask)
	}

	#[inline(always)]
	unsafe fn normalize_q(mut x: V4) -> V4 {
		let zero = set1(0);
		let q = set1(Q);
		let qm1 = set1(Q - 1);
		let m = _mm256_cmpgt_epi64(zero, x);
		x = add_if(m, x, q);
		let m = _mm256_cmpgt_epi64(zero, x);
		x = add_if(m, x, q);
		let m = _mm256_cmpgt_epi64(x, qm1);
		x = sub_if(m, x, q);
		let m = _mm256_cmpgt_epi64(x, qm1);
		sub_if(m, x, q)
	}

	#[inline(always)]
	unsafe fn center_vec(mut x: V4) -> V4 {
		let zero = set1(0);
		let q = set1(Q);
		let qm1 = set1(Q - 1);
		let m = _mm256_cmpgt_epi64(zero, x);
		x = add_if(m, x, q);
		let m = _mm256_cmpgt_epi64(zero, x);
		x = add_if(m, x, q);
		let m = _mm256_cmpgt_epi64(x, qm1);
		x = sub_if(m, x, q);
		let m = _mm256_cmpgt_epi64(x, set1(Q / 2));
		sub_if(m, x, q)
	}

	#[inline(always)]
	unsafe fn abs64(x: V4) -> V4 {
		let zero = set1(0);
		let neg = _mm256_sub_epi64(zero, x);
		let m = _mm256_cmpgt_epi64(zero, x);
		_mm256_blendv_epi8(x, neg, m)
	}

	#[inline(always)]
	unsafe fn max64(a: V4, b: V4) -> V4 {
		let m = _mm256_cmpgt_epi64(b, a);
		_mm256_blendv_epi8(a, b, m)
	}

	#[target_feature(enable = "avx2")]
	unsafe fn ntt(a: &mut [V4; N]) {
		let mut k = 0usize;
		let mut len = 128usize;
		while len > 0 {
			let mut start = 0usize;
			while start < N {
				k += 1;
				let z = set1(ZETAS[k] as i64);
				let mut j = start;
				while j < start + len {
					let t = mul_mont(z, a[j + len]);
					let x = a[j];
					a[j + len] = _mm256_sub_epi64(x, t);
					a[j] = _mm256_add_epi64(x, t);
					j += 1;
				}
				start += 2 * len;
			}
			len >>= 1;
		}
	}

	#[target_feature(enable = "avx2")]
	unsafe fn intt(a: &mut [V4; N]) {
		let mut k = 256usize;
		let mut len = 1usize;
		while len < N {
			let mut start = 0usize;
			while start < N {
				k -= 1;
				let z = set1(-(ZETAS[k] as i64));
				let mut j = start;
				while j < start + len {
					let t = a[j];
					let u = a[j + len];
					a[j] = _mm256_add_epi64(t, u);
					a[j + len] = mul_mont(z, _mm256_sub_epi64(t, u));
					j += 1;
				}
				start += 2 * len;
			}
			len <<= 1;
		}
		let f = set1(41978);
		for v in a.iter_mut() {
			*v = mul_mont(f, *v);
		}
		for v in a.iter_mut() {
			*v = mont_reduce(*v);
		}
	}

	#[target_feature(enable = "avx2")]
	pub unsafe fn eval_batch(
		c_mt1: &[[i64; N]; L],
		inv3_mont: &[[i64; N]; L],
		tail_v: &[u8; 21],
		rng: &mut BatchRng,
		threshold: i64,
		best_w3: &mut [i64; N],
	) -> i64 {
		let mut w_coeff = [_mm256_setzero_si256(); N];
		let zero = set1(0);
		let q = set1(Q);
		let bias = set1(65536);
		let mut state = rng.state;
		for r in 0..N {
			state = _mm256_xor_si256(state, _mm256_slli_epi64::<13>(state));
			state = _mm256_xor_si256(state, _mm256_srli_epi64::<7>(state));
			state = _mm256_xor_si256(state, _mm256_slli_epi64::<17>(state));
			let bits = _mm256_srli_epi64::<47>(state);
			let delta = _mm256_sub_epi64(bits, bias);
			let center =
				if r >= 235 { set1((tail_v[r - 235] as i64) * (2 * GAMMA2)) } else { zero };
			let mut w = _mm256_add_epi64(center, delta);
			let neg = _mm256_cmpgt_epi64(zero, w);
			w = add_if(neg, w, q);
			w_coeff[r] = w;
		}
		rng.state = state;

		let mut w_hat = w_coeff;
		ntt(&mut w_hat);

		let thresh = set1(threshold);
		let mut maxv = zero;
		let mut p = [_mm256_setzero_si256(); N];
		for j in 0..L {
			for s in 0..N {
				let c = set1(c_mt1[j][s]);
				let im = set1(inv3_mont[j][s]);
				let prod = mont_reduce(_mm256_mul_epi32(w_hat[s], im));
				p[s] = normalize_q(_mm256_add_epi64(c, prod));
			}
			intt(&mut p);
			for r in 0..N {
				let ctr = center_vec(p[r]);
				maxv = max64(maxv, abs64(ctr));
			}
			if j == 0 {
				let bad = _mm256_cmpgt_epi64(maxv, thresh);
				if _mm256_movemask_epi8(bad) == -1 {
					return threshold;
				}
			}
		}

		let vals: [i64; 4] = std::mem::transmute(maxv);
		let mut best_lane = 0usize;
		let mut best_val = vals[0];
		for lane in 1..4 {
			if vals[lane] < best_val {
				best_val = vals[lane];
				best_lane = lane;
			}
		}
		if best_val < threshold {
			for r in 0..N {
				let lanes: [i64; 4] = std::mem::transmute(w_coeff[r]);
				best_w3[r] = lanes[best_lane];
			}
			return best_val;
		}
		threshold
	}

	#[target_feature(enable = "avx2")]
	pub unsafe fn test_fixed_w(
		c_mt1: &[[i64; N]; L],
		inv3_mont: &[[i64; N]; L],
		w3: &[i64; N],
	) -> i64 {
		let mut w_hat = [set1(0); N];
		for r in 0..N {
			w_hat[r] = set1(w3[r]);
		}
		ntt(&mut w_hat);
		let zero = set1(0);
		let mut maxv = zero;
		let mut p = [set1(0); N];
		for j in 0..L {
			for s in 0..N {
				let c = set1(c_mt1[j][s]);
				let im = set1(inv3_mont[j][s]);
				let prod = mont_reduce(_mm256_mul_epi32(w_hat[s], im));
				p[s] = normalize_q(_mm256_add_epi64(c, prod));
			}
			intt(&mut p);
			for r in 0..N {
				let ctr = center_vec(p[r]);
				maxv = max64(maxv, abs64(ctr));
			}
		}
		let vals: [i64; 4] = std::mem::transmute(maxv);
		vals[0]
	}

	#[target_feature(enable = "avx2")]
	pub unsafe fn selftest() -> bool {
		fn mont_scalar(a: i64) -> i64 {
			let t = (a as i32).wrapping_mul(Q_INV) as i64;
			a.wrapping_sub(t.wrapping_mul(Q)) >> 32
		}
		let mut x = 0x1234_5678_9ABC_DEF0u64;
		let mut next = || {
			x ^= x << 13;
			x ^= x >> 7;
			x ^= x << 17;
			x
		};
		let mut vals = [0i64; 4];
		for v in vals.iter_mut() {
			*v = (next() % (Q as u64)) as i64 - Q / 2;
		}
		let vv: V4 = std::mem::transmute(vals);
		let got = mont_reduce(vv);
		let got_arr: [i64; 4] = std::mem::transmute(got);
		for i in 0..4 {
			if got_arr[i] != mont_scalar(vals[i]) {
				return false;
			}
		}
		let mut poly = [0i64; N];
		for p in poly.iter_mut() {
			*p = (next() % (Q as u64)) as i64;
		}
		let mut scalar = poly;
		crate::crypto::ntt(&mut scalar);
		let mut vec = [std::arch::x86_64::_mm256_setzero_si256(); N];
		for s in 0..N {
			vec[s] = set1(poly[s]);
		}
		ntt(&mut vec);
		for i in 0..N {
			let arr: [i64; 4] = std::mem::transmute(vec[i]);
			if arr[0] != scalar[i] {
				return false;
			}
		}
		let mut scalar_inv = scalar;
		crate::crypto::intt(&mut scalar_inv);
		intt(&mut vec);
		for i in 0..N {
			let arr: [i64; 4] = std::mem::transmute(vec[i]);
			if arr[0] != scalar_inv[i] {
				return false;
			}
		}
		true
	}
}

#[cfg(target_arch = "x86_64")]
pub unsafe fn eval_batch(
	c_mt1: &[[i64; N]; L],
	inv3_mont: &[[i64; N]; L],
	tail_v: &[u8; 21],
	rng: &mut BatchRng,
	threshold: i64,
	best_w3: &mut [i64; N],
) -> i64 {
	imp::eval_batch(c_mt1, inv3_mont, tail_v, rng, threshold, best_w3)
}

#[cfg(target_arch = "x86_64")]
pub unsafe fn test_fixed_w(c_mt1: &[[i64; N]; L], inv3_mont: &[[i64; N]; L], w3: &[i64; N]) -> i64 {
	imp::test_fixed_w(c_mt1, inv3_mont, w3)
}

#[cfg(target_arch = "x86_64")]
pub unsafe fn selftest() -> bool {
	imp::selftest()
}

#[cfg(not(target_arch = "x86_64"))]
pub unsafe fn eval_batch(
	_c_mt1: &[[i64; N]; L],
	_inv3_mont: &[[i64; N]; L],
	_tail_v: &[u8; 21],
	_rng: &mut BatchRng,
	threshold: i64,
	_best_w3: &mut [i64; N],
) -> i64 {
	threshold
}

#[cfg(not(target_arch = "x86_64"))]
pub unsafe fn test_fixed_w(
	_c_mt1: &[[i64; N]; L],
	_inv3_mont: &[[i64; N]; L],
	_w3: &[i64; N],
) -> i64 {
	0
}

#[cfg(not(target_arch = "x86_64"))]
pub unsafe fn selftest() -> bool {
	false
}
