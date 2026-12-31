//! Optional AVX-512 (F+DQ) batch path for eight low-bit candidates at once.
//! Everything falls back to scalar when the CPU or compiler target lacks it.

#[cfg(target_arch = "x86_64")]
use crate::crypto::{GAMMA2, L, N, Q, Q_INV, ZETAS};
#[cfg(not(target_arch = "x86_64"))]
use crate::crypto::{L, N};

#[cfg(target_arch = "x86_64")]
pub struct BatchRng {
	state: std::arch::x86_64::__m512i,
}

#[cfg(not(target_arch = "x86_64"))]
pub struct BatchRng;

#[cfg(target_arch = "x86_64")]
pub fn available() -> bool {
	std::is_x86_feature_detected!("avx512f") && std::is_x86_feature_detected!("avx512dq")
}

#[cfg(not(target_arch = "x86_64"))]
pub fn available() -> bool {
	false
}

#[cfg(target_arch = "x86_64")]
pub fn new_rng(seeds: [u64; 8]) -> BatchRng {
	use std::arch::x86_64::*;
	unsafe {
		let arr: [i64; 8] = std::array::from_fn(|i| seeds[i] as i64);
		BatchRng { state: _mm512_loadu_si512(arr.as_ptr() as *const __m512i) }
	}
}

#[cfg(not(target_arch = "x86_64"))]
pub fn new_rng(_seeds: [u64; 8]) -> BatchRng {
	BatchRng
}

#[cfg(target_arch = "x86_64")]
mod imp {
	use super::*;
	use std::arch::x86_64::*;

	pub type Vec8 = __m512i;

	#[inline(always)]
	unsafe fn set1(x: i64) -> Vec8 {
		_mm512_set1_epi64(x)
	}

	#[inline(always)]
	unsafe fn mont_reduce(a: Vec8) -> Vec8 {
		// t = (a as i32).wrapping_mul(Q_INV) as i64
		let prod = _mm512_mul_epi32(a, set1(Q_INV as i64));
		let t = _mm512_srai_epi64::<32>(_mm512_slli_epi64::<32>(prod));
		let tq = _mm512_mullo_epi64(t, set1(Q));
		let diff = _mm512_sub_epi64(a, tq);
		_mm512_srai_epi64::<32>(diff)
	}

	#[inline(always)]
	unsafe fn mul_mont(a: Vec8, b: Vec8) -> Vec8 {
		mont_reduce(_mm512_mullo_epi64(a, b))
	}

	#[target_feature(enable = "avx512f,avx512dq")]
	pub unsafe fn ntt(a: &mut [Vec8; N]) {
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
					a[j + len] = _mm512_sub_epi64(x, t);
					a[j] = _mm512_add_epi64(x, t);
					j += 1;
				}
				start += 2 * len;
			}
			len >>= 1;
		}
	}

	#[target_feature(enable = "avx512f,avx512dq")]
	pub unsafe fn intt(a: &mut [Vec8; N]) {
		// invntt_tomont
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
					a[j] = _mm512_add_epi64(t, u);
					a[j + len] = mul_mont(z, _mm512_sub_epi64(t, u));
					j += 1;
				}
				start += 2 * len;
			}
			len <<= 1;
		}
		let f = set1(41978);
		for v in a.iter_mut() {
			*v = mont_reduce(_mm512_mullo_epi64(f, *v));
		}
		// Undo the R factor (scalar intt's final montgomery_reduce).
		for v in a.iter_mut() {
			*v = mont_reduce(*v);
		}
	}

	#[inline(always)]
	unsafe fn normalize_q(mut x: Vec8) -> Vec8 {
		let zero = set1(0);
		let q = set1(Q);
		let qm1 = set1(Q - 1);
		let neg = _mm512_cmpgt_epi64_mask(zero, x);
		x = _mm512_mask_add_epi64(x, neg, x, q);
		let neg2 = _mm512_cmpgt_epi64_mask(zero, x);
		x = _mm512_mask_add_epi64(x, neg2, x, q);
		let ge = _mm512_cmpgt_epi64_mask(x, qm1);
		x = _mm512_mask_sub_epi64(x, ge, x, q);
		let ge2 = _mm512_cmpgt_epi64_mask(x, qm1);
		_mm512_mask_sub_epi64(x, ge2, x, q)
	}

	#[inline(always)]
	unsafe fn center_vec(mut x: Vec8) -> Vec8 {
		let zero = set1(0);
		let q = set1(Q);
		let qm1 = set1(Q - 1);
		let neg = _mm512_cmpgt_epi64_mask(zero, x);
		x = _mm512_mask_add_epi64(x, neg, x, q);
		let neg2 = _mm512_cmpgt_epi64_mask(zero, x);
		x = _mm512_mask_add_epi64(x, neg2, x, q);
		let ge = _mm512_cmpgt_epi64_mask(x, qm1);
		x = _mm512_mask_sub_epi64(x, ge, x, q);
		let hi = _mm512_cmpgt_epi64_mask(x, set1(Q / 2));
		_mm512_mask_sub_epi64(x, hi, x, q)
	}

	#[target_feature(enable = "avx512f,avx512dq")]
	pub unsafe fn eval_batch(
		c_mt1: &[[i64; N]; L],
		inv3_mont: &[[i64; N]; L],
		tail_v: &[u8; 21],
		rng: &mut BatchRng,
		threshold: i64,
		best_w3: &mut [i64; N],
	) -> i64 {
		let mut w_coeff = [_mm512_setzero_si512(); N];
		let zero = set1(0);
		let q = set1(Q);
		let bias = set1(65536);
		let mut state = rng.state;
		for r in 0..N {
			state = _mm512_xor_si512(state, _mm512_slli_epi64::<13>(state));
			state = _mm512_xor_si512(state, _mm512_srli_epi64::<7>(state));
			state = _mm512_xor_si512(state, _mm512_slli_epi64::<17>(state));
			let bits = _mm512_srli_epi64::<47>(state);
			let delta = _mm512_sub_epi64(bits, bias);
			let center =
				if r >= 235 { set1((tail_v[r - 235] as i64) * (2 * GAMMA2)) } else { zero };
			let mut w = _mm512_add_epi64(center, delta);
			let neg = _mm512_cmpgt_epi64_mask(zero, w);
			w = _mm512_mask_add_epi64(w, neg, w, q);
			w_coeff[r] = w;
		}
		rng.state = state;

		let mut w_hat = w_coeff;
		ntt(&mut w_hat);

		let thresh = set1(threshold);
		let mut maxv = zero;
		let mut p = [_mm512_setzero_si512(); N];
		for j in 0..L {
			for s in 0..N {
				let c = set1(c_mt1[j][s]);
				let im = set1(inv3_mont[j][s]);
				let prod = mont_reduce(_mm512_mullo_epi64(w_hat[s], im));
				let sum = _mm512_add_epi64(c, prod);
				p[s] = normalize_q(sum);
			}
			intt(&mut p);
			for r in 0..N {
				let ctr = center_vec(p[r]);
				let ab = _mm512_abs_epi64(ctr);
				maxv = _mm512_max_epi64(maxv, ab);
			}
			if j == 0 {
				let bad = _mm512_cmpgt_epi64_mask(maxv, thresh);
				if bad == 0xFFu8 {
					return threshold;
				}
			}
		}

		let vals: [i64; 8] = std::mem::transmute(maxv);
		let mut best_lane = 0usize;
		let mut best_val = vals[0];
		for lane in 1..8 {
			if vals[lane] < best_val {
				best_val = vals[lane];
				best_lane = lane;
			}
		}
		if best_val < threshold {
			for r in 0..N {
				let lanes: [i64; 8] = std::mem::transmute(w_coeff[r]);
				best_w3[r] = lanes[best_lane];
			}
			return best_val;
		}
		threshold
	}

	#[target_feature(enable = "avx512f,avx512dq")]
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
				let prod = mont_reduce(_mm512_mullo_epi64(w_hat[s], im));
				p[s] = normalize_q(_mm512_add_epi64(c, prod));
			}
			intt(&mut p);
			for r in 0..N {
				let ctr = center_vec(p[r]);
				let ab = _mm512_abs_epi64(ctr);
				maxv = _mm512_max_epi64(maxv, ab);
			}
		}
		let vals: [i64; 8] = std::mem::transmute(maxv);
		vals[0]
	}

	#[target_feature(enable = "avx512f,avx512dq")]
	pub unsafe fn selftest() -> bool {
		// Scalar comparison formula for montgomery_reduce.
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
		// Montgomery reduction check.
		let mut vals = [0i64; 8];
		for v in vals.iter_mut() {
			*v = (next() % (Q as u64)) as i64 - Q / 2;
		}
		let vv: Vec8 = std::mem::transmute(vals);
		let got = mont_reduce(vv);
		let got_arr: [i64; 8] = std::mem::transmute(got);
		for i in 0..8 {
			if got_arr[i] != mont_scalar(vals[i]) {
				return false;
			}
		}
		// NTT + intt check against the scalar implementation.
		let mut poly = [0i64; N];
		for p in poly.iter_mut() {
			*p = (next() % (Q as u64)) as i64;
		}
		let mut scalar = poly;
		crate::crypto::ntt(&mut scalar);
		let mut vec = [std::arch::x86_64::_mm512_setzero_si512(); N];
		for s in 0..N {
			vec[s] = set1(poly[s]);
		}
		ntt(&mut vec);
		for i in 0..N {
			let arr: [i64; 8] = std::mem::transmute(vec[i]);
			if arr[0] != scalar[i] {
				return false;
			}
		}
		let mut scalar_inv = scalar;
		crate::crypto::intt(&mut scalar_inv);
		intt(&mut vec);
		for i in 0..N {
			let arr: [i64; 8] = std::mem::transmute(vec[i]);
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

#[cfg(not(target_arch = "x86_64"))]
pub unsafe fn test_fixed_w(
	_c_mt1: &[[i64; N]; L],
	_inv3_mont: &[[i64; N]; L],
	_w3: &[i64; N],
) -> i64 {
	0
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
pub unsafe fn selftest() -> bool {
	false
}
