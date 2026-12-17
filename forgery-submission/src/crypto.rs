//! Self-contained primitives the forger needs: SHAKE128/256 (Keccak-f1600),
//! ML-DSA-44 NTT conventions, ExpandA, packing and rounding.
//! No external dependencies: the submission crate's dependency list is frozen.

pub const Q: i64 = 8380417;
pub const N: usize = 256;
pub const K: usize = 4;
pub const L: usize = 4;
pub const D: u32 = 13;
pub const GAMMA2: i64 = 95232;
pub const TAU: usize = 39;
pub const CD: usize = 32;
pub const W1_BYTES: usize = K * 192;
const Q_INV: i32 = 58728449;
const MONT_R_INV: i64 = 8265825; // 2^-32 mod q

const RC: [u64; 24] = [
	0x0000000000000001,
	0x0000000000008082,
	0x800000000000808a,
	0x8000000080008000,
	0x000000000000808b,
	0x0000000080000001,
	0x8000000080008081,
	0x8000000000008009,
	0x000000000000008a,
	0x0000000000000088,
	0x0000000080008009,
	0x000000008000000a,
	0x000000008000808b,
	0x800000000000008b,
	0x8000000000008089,
	0x8000000000008003,
	0x8000000000008002,
	0x8000000000000080,
	0x000000000000800a,
	0x800000008000000a,
	0x8000000080008081,
	0x8000000000008080,
	0x0000000080000001,
	0x8000000080008008,
];

const ROTC: [u32; 24] =
	[1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];
const PILN: [usize; 24] =
	[10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];

fn keccak_f(a: &mut [u64; 25]) {
	for &rc in &RC {
		let mut bc = [0u64; 5];
		for i in 0..5 {
			bc[i] = a[i] ^ a[i + 5] ^ a[i + 10] ^ a[i + 15] ^ a[i + 20];
		}
		for i in 0..5 {
			let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
			for j in (0..25).step_by(5) {
				a[j + i] ^= t;
			}
		}
		let mut t = a[1];
		for i in 0..24 {
			let j = PILN[i];
			let tmp = a[j];
			a[j] = t.rotate_left(ROTC[i]);
			t = tmp;
		}
		for j in (0..25).step_by(5) {
			for i in 0..5 {
				bc[i] = a[j + i];
			}
			for i in 0..5 {
				a[j + i] ^= (!bc[(i + 1) % 5]) & bc[(i + 2) % 5];
			}
		}
		a[0] ^= rc;
	}
}

pub struct Shake {
	state: [u64; 25],
	rate: usize,
	pos: usize,
}

impl Shake {
	pub fn new(rate: usize) -> Self {
		Shake { state: [0; 25], rate, pos: 0 }
	}
	pub fn absorb(&mut self, mut data: &[u8]) {
		while !data.is_empty() {
			if self.pos % 8 == 0 && data.len() >= 8 {
				let v = u64::from_le_bytes(data[..8].try_into().unwrap());
				self.state[self.pos / 8] ^= v;
				self.pos += 8;
				data = &data[8..];
			} else {
				let byte = data[0];
				let lane = self.pos / 8;
				let shift = (self.pos % 8) * 8;
				self.state[lane] ^= (byte as u64) << shift;
				self.pos += 1;
				data = &data[1..];
			}
			if self.pos == self.rate {
				keccak_f(&mut self.state);
				self.pos = 0;
			}
		}
	}
	pub fn finalize(&mut self) {
		let lane = self.pos / 8;
		let shift = (self.pos % 8) * 8;
		self.state[lane] ^= 0x1Fu64 << shift;
		self.state[(self.rate - 1) / 8] ^= 0x80u64 << (((self.rate - 1) % 8) * 8);
		keccak_f(&mut self.state);
		self.pos = 0;
	}
	pub fn squeeze(&mut self, mut out: &mut [u8]) {
		while !out.is_empty() {
			if self.pos == self.rate {
				keccak_f(&mut self.state);
				self.pos = 0;
			}
			let byte = (self.state[self.pos / 8] >> ((self.pos % 8) * 8)) as u8;
			out[0] = byte;
			out = &mut out[1..];
			self.pos += 1;
		}
	}
}

pub fn shake256(pieces: &[&[u8]], out: &mut [u8]) {
	let mut s = Shake::new(136);
	for p in pieces {
		s.absorb(p);
	}
	s.finalize();
	s.squeeze(out);
}

#[allow(dead_code)]
pub fn shake128(pieces: &[&[u8]], out: &mut [u8]) {
	let mut s = Shake::new(168);
	for p in pieces {
		s.absorb(p);
	}
	s.finalize();
	s.squeeze(out);
}

pub fn message_representative(pk: &[u8], message: &[u8]) -> [u8; 64] {
	let mut h = [0u8; 64];
	shake256(&[pk], &mut h);
	let mut mu = [0u8; 64];
	shake256(&[&h, &[0u8, 0u8], message], &mut mu);
	mu
}

/// Solve a 4x4 system modulo q, returning the inverse matrix if invertible.
pub fn invert_4x4(m: &[[i64; 4]; 4]) -> Option<[[i64; 4]; 4]> {
	let mut a = *m;
	let mut inv = [[0i64; 4]; 4];
	for i in 0..4 {
		inv[i][i] = 1;
	}
	for col in 0..4 {
		let mut piv = None;
		for r in col..4 {
			if a[r][col].rem_euclid(Q) != 0 {
				piv = Some(r);
				break;
			}
		}
		let piv = piv?;
		a.swap(col, piv);
		inv.swap(col, piv);
		let p = a[col][col].rem_euclid(Q);
		let pinv = pow_mod(p, (Q - 2) as u64);
		for j in 0..4 {
			a[col][j] = a[col][j].rem_euclid(Q) * pinv % Q;
			inv[col][j] = inv[col][j].rem_euclid(Q) * pinv % Q;
		}
		for r in 0..4 {
			if r == col {
				continue;
			}
			let f = a[r][col].rem_euclid(Q);
			if f == 0 {
				continue;
			}
			for j in 0..4 {
				a[r][j] = (a[r][j] - f * a[col][j]).rem_euclid(Q);
				inv[r][j] = (inv[r][j] - f * inv[col][j]).rem_euclid(Q);
			}
		}
	}
	Some(inv)
}

pub fn pow_mod(mut base: i64, mut exp: u64) -> i64 {
	let mut acc = 1i64;
	base %= Q;
	while exp > 0 {
		if exp & 1 == 1 {
			acc = acc * base % Q;
		}
		base = base * base % Q;
		exp >>= 1;
	}
	acc
}

/// ExpandA(rho): K x L polynomials in the crate's NTT domain convention.
pub fn expand_a(rho: &[u8]) -> Vec<Vec<[i64; N]>> {
	let mut a = vec![vec![[0i64; N]; L]; K];
	for i in 0..K {
		for j in 0..L {
			let mut s = Shake::new(168);
			s.absorb(rho);
			s.absorb(&[j as u8, i as u8]);
			s.finalize();
			let mut buf = [0u8; 168];
			let mut filled = 0usize;
			let mut ctr = 0usize;
			let mut have_block = false;
			while ctr < N {
				if !have_block || filled + 3 > 168 {
					s.squeeze(&mut buf);
					filled = 0;
					have_block = true;
				}
				let t = (buf[filled] as u32) |
					((buf[filled + 1] as u32) << 8) |
					((buf[filled + 2] as u32) << 16);
				filled += 3;
				let t = (t & 0x7FFFFF) as i64;
				if t < Q {
					a[i][j][ctr] = t;
					ctr += 1;
				}
			}
		}
	}
	a
}

/// Unpack the public key: returns (rho, t1 polys).
pub fn unpack_pk(pk: &[u8]) -> ([u8; 32], Vec<[i64; N]>) {
	let mut rho = [0u8; 32];
	rho.copy_from_slice(&pk[..32]);
	let mut t1 = vec![[0i64; N]; K];
	for i in 0..K {
		let off = 32 + i * 320;
		let a = &pk[off..off + 320];
		for j in 0..64 {
			let b0 = a[5 * j] as i64;
			let b1 = a[5 * j + 1] as i64;
			let b2 = a[5 * j + 2] as i64;
			let b3 = a[5 * j + 3] as i64;
			let b4 = a[5 * j + 4] as i64;
			t1[i][4 * j] = (b0 | (b1 << 8)) & 0x3FF;
			t1[i][4 * j + 1] = ((b1 >> 2) | (b2 << 6)) & 0x3FF;
			t1[i][4 * j + 2] = ((b2 >> 4) | (b3 << 4)) & 0x3FF;
			t1[i][4 * j + 3] = ((b3 >> 6) | (b4 << 2)) & 0x3FF;
		}
	}
	(rho, t1)
}

const ZETAS: [i32; N] = [
	0, 25847, -2608894, -518909, 237124, -777960, -876248, 466468, 1826347, 2353451, -359251,
	-2091905, 3119733, -2884855, 3111497, 2680103, 2725464, 1024112, -1079900, 3585928, -549488,
	-1119584, 2619752, -2108549, -2118186, -3859737, -1399561, -3277672, 1757237, -19422, 4010497,
	280005, 2706023, 95776, 3077325, 3530437, -1661693, -3592148, -2537516, 3915439, -3861115,
	-3043716, 3574422, -2867647, 3539968, -300467, 2348700, -539299, -1699267, -1643818, 3505694,
	-3821735, 3507263, -2140649, -1600420, 3699596, 811944, 531354, 954230, 3881043, 3900724,
	-2556880, 2071892, -2797779, -3930395, -1528703, -3677745, -3041255, -1452451, 3475950,
	2176455, -1585221, -1257611, 1939314, -4083598, -1000202, -3190144, -3157330, -3632928, 126922,
	3412210, -983419, 2147896, 2715295, -2967645, -3693493, -411027, -2477047, -671102, -1228525,
	-22981, -1308169, -381987, 1349076, 1852771, -1430430, -3343383, 264944, 508951, 3097992,
	44288, -1100098, 904516, 3958618, -3724342, -8578, 1653064, -3249728, 2389356, -210977, 759969,
	-1316856, 189548, -3553272, 3159746, -1851402, -2409325, -177440, 1315589, 1341330, 1285669,
	-1584928, -812732, -1439742, -3019102, -3881060, -3628969, 3839961, 2091667, 3407706, 2316500,
	3817976, -3342478, 2244091, -2446433, -3562462, 266997, 2434439, -1235728, 3513181, -3520352,
	-3759364, -1197226, -3193378, 900702, 1859098, 909542, 819034, 495491, -1613174, -43260,
	-522500, -655327, -3122442, 2031748, 3207046, -3556995, -525098, -768622, -3595838, 342297,
	286988, -2437823, 4108315, 3437287, -3342277, 1735879, 203044, 2842341, 2691481, -2590150,
	1265009, 4055324, 1247620, 2486353, 1595974, -3767016, 1250494, 2635921, -3548272, -2994039,
	1869119, 1903435, -1050970, -1333058, 1237275, -3318210, -1430225, -451100, 1312455, 3306115,
	-1962642, -1279661, 1917081, -2546312, -1374803, 1500165, 777191, 2235880, 3406031, -542412,
	-2831860, -1671176, -1846953, -2584293, -3724270, 594136, -3776993, -2013608, 2432395, 2454455,
	-164721, 1957272, 3369112, 185531, -1207385, -3183426, 162844, 1616392, 3014001, 810149,
	1652634, -3694233, -1799107, -3038916, 3523897, 3866901, 269760, 2213111, -975884, 1717735,
	472078, -426683, 1723600, -1803090, 1910376, -1667432, -1104333, -260646, -3833893, -2939036,
	-2235985, -420899, -2286327, 183443, -976891, 1612842, -3545687, -554416, 3919660, -48306,
	-1362209, 3937738, 1400424, -846154, 1976782,
];

#[inline]
fn montgomery_reduce(a: i64) -> i64 {
	let t = (a as i32).wrapping_mul(Q_INV) as i64;
	a.wrapping_sub(t.wrapping_mul(Q)) >> 32
}

pub fn ntt(a: &mut [i64; N]) {
	let mut k = 0usize;
	let mut len = 128usize;
	while len > 0 {
		let mut start = 0usize;
		while start < N {
			k += 1;
			let zeta = ZETAS[k] as i64;
			let mut j = start;
			while j < start + len {
				let t = montgomery_reduce(zeta.wrapping_mul(a[j + len]));
				a[j + len] = a[j] - t;
				a[j] += t;
				j += 1;
			}
			start += 2 * len;
		}
		len >>= 1;
	}
}

pub fn invntt_tomont(a: &mut [i64; N]) {
	let mut k = 256usize;
	let mut len = 1usize;
	const F: i64 = 41978;
	while len < N {
		let mut start = 0usize;
		while start < N {
			k -= 1;
			let zeta = -(ZETAS[k] as i64);
			let mut j = start;
			while j < start + len {
				let t = a[j];
				a[j] = t + a[j + len];
				a[j + len] = t - a[j + len];
				a[j + len] = montgomery_reduce(zeta.wrapping_mul(a[j + len]));
				j += 1;
			}
			start += 2 * len;
		}
		len <<= 1;
	}
	for v in a.iter_mut() {
		*v = montgomery_reduce(F.wrapping_mul(*v));
	}
}

/// True coefficient-domain inverse NTT (undoes invntt_tomont's R factor).
pub fn intt(a: &mut [i64; N]) {
	invntt_tomont(a);
	for v in a.iter_mut() {
		*v = (v.rem_euclid(Q) * MONT_R_INV).rem_euclid(Q);
	}
}

pub fn center(x: i64) -> i64 {
	let r = x.rem_euclid(Q);
	if r > Q / 2 {
		r - Q
	} else {
		r
	}
}

/// SampleInBall from the challenge seed.
pub fn challenge_poly(seed: &[u8; CD]) -> [i64; N] {
	let mut s = Shake::new(136);
	s.absorb(seed);
	s.finalize();
	let mut block = [0u8; 136];
	s.squeeze(&mut block);
	let mut signs = 0u64;
	for i in 0..8 {
		signs |= (block[i] as u64) << (8 * i);
	}
	let mut pos = 8usize;
	let mut c = [0i64; N];
	for i in (N - TAU)..N {
		let b = loop {
			if pos >= 136 {
				s.squeeze(&mut block);
				pos = 0;
			}
			let cand = block[pos] as usize;
			pos += 1;
			if cand <= i {
				break cand;
			}
		};
		c[i] = c[b];
		c[b] = 1 - 2 * ((signs & 1) as i64);
		signs >>= 1;
	}
	c
}

/// Pack a 6-bit w1 vector (K * N coefficients in 0..43) as ML-DSA does.
pub fn pack_w1(w1: &[[u8; N]; K]) -> [u8; W1_BYTES] {
	let mut out = [0u8; W1_BYTES];
	for p in 0..K {
		let base = p * 192;
		for i in 0..64 {
			let a0 = w1[p][4 * i] as u8;
			let a1 = w1[p][4 * i + 1] as u8;
			let a2 = w1[p][4 * i + 2] as u8;
			let a3 = w1[p][4 * i + 3] as u8;
			out[base + 3 * i] = a0 | (a1 << 6);
			out[base + 3 * i + 1] = (a1 >> 2) | (a2 << 4);
			out[base + 3 * i + 2] = (a2 >> 4) | (a3 << 2);
		}
	}
	out
}
