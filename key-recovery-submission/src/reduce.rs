//! Fast incremental floating-point LLL and BKZ on a Workspace, with
//! arbitrary-precision row scratch for the rare large size-reduction
//! coefficient. Adapted from the reference reducer's algorithms but keeps
//! the Gram-Schmidt update incremental instead of recomputing Householder
//! reflectors for every size reduction.

use qp_rusty_crystals_lattice_attack::reducers::workspace::Workspace;

#[derive(Clone, Debug)]
struct Big {
	neg: bool,
	limbs: Vec<u32>,
}

impl Big {
	fn normalize(&mut self) {
		while self.limbs.last() == Some(&0) {
			self.limbs.pop();
		}
		if self.limbs.is_empty() {
			self.neg = false;
		}
	}
	fn is_zero(&self) -> bool {
		self.limbs.is_empty()
	}
	fn from_i64(x: i64) -> Big {
		let neg = x < 0;
		let u = x.unsigned_abs();
		let limbs = vec![u as u32, (u >> 32) as u32];
		let mut b = Big { neg, limbs };
		b.normalize();
		b
	}
	fn from_f64(x: f64) -> Big {
		let x = x.round();
		if x == 0.0 {
			return Big { neg: false, limbs: vec![] };
		}
		let neg = x < 0.0;
		let bits = x.abs().to_bits();
		let exp = ((bits >> 52) & 0x7ff) as i64 - 1023;
		let mant = (bits & ((1u64 << 52) - 1)) | (1u64 << 52);
		// value = mant * 2^(exp - 52)
		let shift = exp - 52;
		let mut b = Big::from_i64(mant as i64);
		b.neg = neg;
		if shift >= 0 {
			b = b.shl(shift as usize);
		} else {
			// integer-valued f64: low bits are zero
			b = b.shr((-shift) as usize);
		}
		b.normalize();
		b
	}
	fn shl(&self, s: usize) -> Big {
		if self.is_zero() {
			return self.clone();
		}
		let word = s / 32;
		let bit = s % 32;
		let mut limbs = vec![0u32; word];
		let mut carry = 0u64;
		for &w in &self.limbs {
			let v = ((w as u64) << bit) | carry;
			limbs.push(v as u32);
			carry = v >> 32;
		}
		if carry != 0 {
			limbs.push(carry as u32);
		}
		let mut b = Big { neg: self.neg, limbs };
		b.normalize();
		b
	}
	fn shr(&self, s: usize) -> Big {
		if self.is_zero() {
			return self.clone();
		}
		let word = s / 32;
		if word >= self.limbs.len() {
			return Big { neg: false, limbs: vec![] };
		}
		let bit = s % 32;
		let mut limbs = Vec::with_capacity(self.limbs.len() - word);
		for i in word..self.limbs.len() {
			let lo = self.limbs[i] >> bit;
			let hi = if bit > 0 && i + 1 < self.limbs.len() {
				self.limbs[i + 1] << (32 - bit)
			} else {
				0
			};
			limbs.push(lo | hi);
		}
		let mut b = Big { neg: self.neg, limbs };
		b.normalize();
		b
	}
	fn cmp_abs(&self, other: &Big) -> std::cmp::Ordering {
		if self.limbs.len() != other.limbs.len() {
			return self.limbs.len().cmp(&other.limbs.len());
		}
		for i in (0..self.limbs.len()).rev() {
			if self.limbs[i] != other.limbs[i] {
				return self.limbs[i].cmp(&other.limbs[i]);
			}
		}
		std::cmp::Ordering::Equal
	}
	fn add_abs(a: &[u32], b: &[u32]) -> Vec<u32> {
		let n = a.len().max(b.len());
		let mut out = Vec::with_capacity(n + 1);
		let mut carry = 0u64;
		for i in 0..n {
			let av = *a.get(i).unwrap_or(&0) as u64;
			let bv = *b.get(i).unwrap_or(&0) as u64;
			let s = av + bv + carry;
			out.push(s as u32);
			carry = s >> 32;
		}
		if carry > 0 {
			out.push(carry as u32);
		}
		out
	}
	fn sub_abs(a: &[u32], b: &[u32]) -> Vec<u32> {
		// assumes |a| >= |b|
		let mut out = Vec::with_capacity(a.len());
		let mut borrow = 0i64;
		for i in 0..a.len() {
			let av = a[i] as i64;
			let bv = *b.get(i).unwrap_or(&0) as i64;
			let mut d = av - bv - borrow;
			if d < 0 {
				d += 1i64 << 32;
				borrow = 1;
			} else {
				borrow = 0;
			}
			out.push(d as u32);
		}
		out
	}
	fn add(&self, other: &Big) -> Big {
		if self.neg == other.neg {
			let mut b = Big { neg: self.neg, limbs: Big::add_abs(&self.limbs, &other.limbs) };
			b.normalize();
			b
		} else {
			match self.cmp_abs(other) {
				std::cmp::Ordering::Equal => Big { neg: false, limbs: vec![] },
				std::cmp::Ordering::Greater => {
					let mut b =
						Big { neg: self.neg, limbs: Big::sub_abs(&self.limbs, &other.limbs) };
					b.normalize();
					b
				},
				std::cmp::Ordering::Less => {
					let mut b =
						Big { neg: other.neg, limbs: Big::sub_abs(&other.limbs, &self.limbs) };
					b.normalize();
					b
				},
			}
		}
	}
	fn neg(&self) -> Big {
		if self.is_zero() {
			return self.clone();
		}
		Big { neg: !self.neg, limbs: self.limbs.clone() }
	}
	fn mul_i64(&self, x: i64) -> Big {
		if self.is_zero() || x == 0 {
			return Big { neg: false, limbs: vec![] };
		}
		let neg = self.neg != (x < 0);
		let xu = x.unsigned_abs();
		let mut out = Vec::with_capacity(self.limbs.len() + 2);
		let mut carry = 0u128;
		for &w in &self.limbs {
			let v = (w as u128) * (xu as u128) + carry;
			out.push(v as u32);
			carry = v >> 32;
		}
		while carry > 0 {
			out.push(carry as u32);
			carry >>= 32;
		}
		let mut b = Big { neg, limbs: out };
		b.normalize();
		b
	}
	fn to_i64(&self) -> Option<i64> {
		if self.limbs.len() > 2 {
			return None;
		}
		let mut u = 0u64;
		for (i, &w) in self.limbs.iter().enumerate() {
			u |= (w as u64) << (32 * i);
		}
		if self.neg {
			if u == 1u64 << 63 {
				Some(i64::MIN)
			} else if u <= i64::MAX as u64 {
				Some(-(u as i64))
			} else {
				None
			}
		} else if u <= i64::MAX as u64 {
			Some(u as i64)
		} else {
			None
		}
	}
}

/// row_k -= c * row_j exactly. Returns false only if the result does not fit
/// in i64 (caller then takes a slow path).
fn subtract_row(row_k: &mut [i64], row_j: &[i64], c: f64) -> bool {
	if !(c.abs() < 9.0e18) {
		return false;
	}
	let ci = c as i64;
	let ci128 = ci as i128;
	for idx in 0..row_k.len() {
		let v = row_k[idx] as i128 - ci128 * (row_j[idx] as i128);
		if v < i64::MIN as i128 || v > i64::MAX as i128 {
			// Undo the prefix already written so the caller can retry in BigInt.
			for p in 0..idx {
				row_k[p] = (row_k[p] as i128 + ci128 * (row_j[p] as i128)) as i64;
			}
			return false;
		}
		row_k[idx] = v as i64;
	}
	true
}

fn subtract_row_slow(row_k: &mut Vec<Big>, row_j: &[i64], c: &Big) {
	for (xk, &xj) in row_k.iter_mut().zip(row_j) {
		if xj != 0 {
			let prod = c.mul_i64(xj);
			*xk = xk.add(&prod.neg());
		}
	}
}

pub fn fast_lll(
	ws: &mut Workspace,
	start: usize,
	end: usize,
	delta: f64,
	eta: f64,
	refresh_every: u64,
	stop: &mut dyn FnMut() -> bool,
) -> bool {
	let d = ws.dim();
	ws.ensure(end.min(d));
	let mut k = start.max(1);
	let mut iters = 0u64;
	let mut swaps = 0u64;
	let mut reduces = 0u64;
	let mut refreshes = 0u64;
	let mut big_count = 0u64;
	let mut since_refresh = 0u64;
	let min_swap = start;
	while k < end {
		iters += 1;
		if iters & 127 == 0 && stop() {
			return false;
		}
		// If the incremental GSO has drifted or rows grew, refresh the
		// workspace from the integer rows.
		if since_refresh >= refresh_every {
			since_refresh = 0;
			ws.invalidate_from(0);
			ws.ensure(d);
			refreshes += 1;
		}
		// size-reduce row k against rows 0..k
		let mut big_row: Option<Vec<Big>> = None;
		let mut passes = 0usize;
		loop {
			passes += 1;
			if passes > 16 || stop() {
				if passes > 16 {
					// Incremental GSO values became unreliable; refresh on the
					// next outer iteration rather than spinning on huge mu.
					since_refresh = refresh_every;
				}
				break;
			}
			let mut pass = false;
			for j in (0..k).rev() {
				let m = ws.mu[k][j];
				if m.abs() > eta {
					reduces += 1;
					since_refresh += 1;
					let c = m.round().clamp(-1e300, 1e300);
					if c == 0.0 || !c.is_finite() {
						continue;
					}
					let (lo, hi) = ws.rows.split_at_mut(k);
					let row_j = &lo[j];
					let row_k = &mut hi[0];
					if big_row.is_none() {
						if !subtract_row(row_k, row_j, c) {
							let mut bk: Vec<Big> =
								row_k.iter().map(|&x| Big::from_i64(x)).collect();
							let cbig = Big::from_f64(c);
							subtract_row_slow(&mut bk, row_j, &cbig);
							big_row = Some(bk);
							big_count += 1;
						}
					} else {
						let cbig = Big::from_f64(c);
						subtract_row_slow(big_row.as_mut().unwrap(), row_j, &cbig);
					}
					for l in 0..j {
						ws.mu[k][l] -= c * ws.mu[j][l];
					}
					ws.mu[k][j] -= c;
					pass = true;
				}
			}
			if !pass {
				break;
			}
		}
		if let Some(bk) = big_row.take() {
			let mut back = Vec::with_capacity(d);
			let mut fit = true;
			for b in &bk {
				match b.to_i64() {
					Some(v) => back.push(v),
					None => {
						fit = false;
						break;
					},
				}
			}
			if fit {
				ws.rows[k].copy_from_slice(&back);
				// force a GSO refresh soon after a big-coefficient row
				since_refresh = refresh_every;
			} else {
				eprintln!("row k={k} does not fit i64 after full size reduction");
				return false;
			}
		}
		// Lovasz
		let m = ws.mu[k][k - 1];
		if k > min_swap && ws.r[k] < (delta - m * m) * ws.r[k - 1] {
			ws.rows.swap(k - 1, k);
			let a = m;
			let r_i = ws.r[k - 1];
			let r_j = ws.r[k];
			let r_i_new = r_j + a * a * r_i;
			let mu_new = a * r_i / r_i_new;
			let r_j_new = r_i * r_j / r_i_new;
			ws.r[k - 1] = r_i_new;
			ws.r[k] = r_j_new;
			for l in (k + 1)..d {
				let old_li = ws.mu[l][k - 1];
				let old_lj = ws.mu[l][k];
				ws.mu[l][k - 1] = old_li * mu_new + old_lj * (1.0 - a * mu_new);
				ws.mu[l][k] = old_li - a * old_lj;
			}
			for j in 0..k - 1 {
				let tmp = ws.mu[k - 1][j];
				ws.mu[k - 1][j] = ws.mu[k][j];
				ws.mu[k][j] = tmp;
			}
			ws.mu[k - 1][k - 1] = 0.0;
			ws.mu[k][k - 1] = mu_new;
			swaps += 1;
			since_refresh += 1;
			k = (k - 1).max(1);
		} else {
			k += 1;
		}
	}
	let _ = (iters, swaps, reduces, refreshes, big_count);
	true
}

pub fn block_radius_sq(ws: &Workspace, k: usize, n: usize, gh_factor: f64) -> f64 {
	let first = ws.r[k] * (1.0 - 1e-6);
	if n < 30 {
		return first;
	}
	let log_vol: f64 = ws.r[k..k + n].iter().map(|v| 0.5 * v.ln()).sum();
	let log_gh = qp_rusty_crystals_lattice_attack::gso::log_gaussian_heuristic(n, log_vol);
	first.min((gh_factor * log_gh.exp()).powi(2))
}

pub fn sync(ws: &mut Workspace) {
	ws.invalidate_from(0);
	ws.ensure(ws.dim());
}

/// Refresh the Householder GSO from row `from` onward. Rows before `from`
/// and their reflectors must be unchanged since the last sync.
pub fn sync_from(ws: &mut Workspace, from: usize) {
	let d = ws.dim();
	if from == 0 {
		sync(ws);
	} else {
		ws.invalidate_from(from);
		ws.ensure(d);
	}
}

pub fn bkz_tour(
	ws: &mut Workspace,
	beta: usize,
	delta: f64,
	eta: f64,
	gh_factor: f64,
	refresh: u64,
	stop: &mut dyn FnMut() -> bool,
) -> Option<usize> {
	use qp_rusty_crystals_lattice_attack::reducers::bkz::{enumerate, insert_euclid};
	use std::cmp::min;
	let d = ws.dim();
	let mut insertions = 0;
	let mut touched = d;
	for k in 0..d - 1 {
		if stop() {
			return None;
		}
		let n = min(beta, d - k);
		if !fast_lll(ws, k, k + n, delta, eta, refresh, stop) {
			return None;
		}
		touched = touched.min(k);
		if stop() {
			return None;
		}
		let radius = block_radius_sq(ws, k, n, gh_factor);
		if let Some((x, _)) = enumerate(ws, k, n, radius, stop) {
			// Rotate the enumeration vector to the front of the block with
			// unimodular row operations, refresh the GSO from the first
			// changed row, and LLL-reduce the whole block with our stop-aware
			// incremental LLL. This avoids the reference insert_lll's
			// unbounded Householder retry loop.
			insert_euclid(ws, k, &x);
			touched = touched.min(k);
			sync_from(ws, touched);
			touched = d;
			insertions += 1;
			if !fast_lll(ws, k, k + n, delta, eta, refresh, stop) {
				return None;
			}
			touched = k;
			if stop() {
				return None;
			}
		}
	}
	Some(insertions)
}
