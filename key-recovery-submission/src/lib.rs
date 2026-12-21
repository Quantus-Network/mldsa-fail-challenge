//! Key-recovery-track submission.
//!
//! The q-ary lattice profile is Z-shaped: only a window around the boundary
//! between the `q` plateau and the unit tail changes under reduction. Fixing
//! the outer `q`-rows and unit rows leaves a smaller q-ary lattice of
//! dimension `2s` (an `s x s` submatrix of `A`); reducing that window and
//! lifting the rows back is equivalent for the score and much cheaper than
//! reducing all 2048 dimensions. Inside the window we run a fast incremental
//! floating-point LLL followed by BKZ tours with enumeration.

mod reduce;

use qp_rusty_crystals_lattice_attack::{
	reducers::workspace::Workspace, Basis, Reducer, Step, StepContext,
};
use reduce::{bkz_tour, fast_lll, sync};

const Q: i64 = 8380417;
const DELTA: f64 = 0.99;
const ETA: f64 = 0.51;
const REFRESH_OPS: u64 = 200_000;
const GH_FACTOR: f64 = 1.1;
/// Half-width of the active window (in rows). The window has dimension 2s;
/// for the full ML-DSA-44 instance this is 600 dimensions vs 2048.
const WINDOW_HALF: usize = 256;
const BETA_START: usize = 10;
const BETA_STEP: usize = 2;
const TOURS_PER_BETA: usize = 3;
/// Enumeration cost grows rapidly past this block size; keep repeating
/// tours here instead of advancing into exponentially slower blocks.
const BETA_MAX: usize = 44;
/// Above beta 38, advance only once a tour's gain falls below this floor;
/// higher-beta tours take much longer, so we stay until the current block
/// size is nearly converged before paying for a larger block.
const HIGH_BETA_GAIN_FLOOR: f64 = 1400.0;

pub fn reducer() -> impl Reducer {
	WindowReducer { state: None }
}

struct State {
	ws: Workspace,
	s: usize,
	m: usize,
	n: usize,
	d: usize,
	a: usize,
	/// `A` entries for the lifted rows' prefix-y coordinates: rows j < a,
	/// columns i < s, copied from the starting basis.
	prefix_a: Vec<Vec<i64>>,
	lll_done: bool,
	beta: usize,
	tours_at_beta: usize,
	/// Reference point for counting improvements per beta.
	last_bits: f64,
}

struct WindowReducer {
	state: Option<State>,
}

impl WindowReducer {
	fn init(&mut self, basis: &Basis) {
		let d = basis.len();
		let m = d / 2;
		let n = m;
		let s = WINDOW_HALF.min(m).max(2);
		let a = m - s;
		let dim = 2 * s;
		// Starting basis of the projected window lattice:
		//   first s rows: q * e_j in the window's y coordinates
		//   next  s rows: (e_i, A_sub[:, i]) for i < s
		let mut rows = vec![vec![0i64; dim]; dim];
		for j in 0..s {
			rows[j][s + j] = Q;
		}
		for i in 0..s {
			rows[s + i][i] = 1;
			for jj in 0..s {
				rows[s + i][s + jj] = basis.rows[m + i][n + a + jj];
			}
		}
		let mut prefix_a = vec![vec![0i64; s]; a];
		for j in 0..a {
			for i in 0..s {
				prefix_a[j][i] = basis.rows[m + i][n + j];
			}
		}
		let ws = Workspace::new(rows);
		self.state = Some(State {
			ws,
			s,
			m,
			n,
			d,
			a,
			prefix_a,
			lll_done: false,
			beta: BETA_START,
			tours_at_beta: 0,
			last_bits: f64::INFINITY,
		});
	}

	/// Lift the reduced window rows back into the full basis, replacing rows
	/// `a .. a + 2s`. Prefix y-coordinates are recomputed from the window x
	/// coordinates and centered modulo q (a unimodular row operation).
	fn lift(st: &State, basis: &mut Basis) {
		let (s, m, n, a) = (st.s, st.m, st.n, st.a);
		let window_start = a;
		for t in 0..2 * s {
			let w = &st.ws.rows[t];
			let mut row = vec![0i64; st.d];
			for i in 0..s {
				row[i] = w[i];
			}
			for jj in 0..s {
				row[n + a + jj] = w[s + jj];
			}
			for j in 0..a {
				let mut acc = 0i128;
				for i in 0..s {
					acc += (w[i] as i128) * (st.prefix_a[j][i] as i128);
				}
				let v = acc.rem_euclid(Q as i128) as i64;
				row[n + j] = if v > Q / 2 { v - Q } else { v };
			}
			basis.rows[window_start + t] = row;
		}
		let _ = m;
	}

	fn approx_bits(ws: &mut Workspace, start_potential: f64) -> f64 {
		sync(ws);
		let d = ws.dim();
		let pot: f64 =
			ws.r.iter().enumerate().map(|(i, &r)| (d - 1 - i) as f64 * 0.5 * r.ln()).sum();
		(start_potential - pot) / core::f64::consts::LN_2
	}
}

impl Reducer for WindowReducer {
	fn name(&self) -> String {
		format!("windowed-fast-lll-bkz(s<={WINDOW_HALF}, beta>={BETA_START})")
	}

	fn step(&mut self, basis: &mut Basis, ctx: &StepContext) -> Step {
		if self.state.is_none() {
			self.init(basis);
		}
		let st = self.state.as_mut().expect("state");
		let dim = st.ws.dim();
		let mut stop = || ctx.should_stop();
		if !st.lll_done {
			st.lll_done = fast_lll(&mut st.ws, 0, dim, DELTA, ETA, REFRESH_OPS, &mut stop);
			if st.lll_done {
				let lnq = (Q as f64).ln();
				let s = st.s as f64;
				let d = dim as f64;
				// start potential of the projected 2s-dimensional q-ary instance
				let start_pot = lnq * (s * (d - 1.0) - s * (s - 1.0) / 2.0);
				st.last_bits = Self::approx_bits(&mut st.ws, start_pot);
			}
			eprintln!(
				"[submission] lll_done={} total={:.1} eta={:.1}s",
				st.lll_done,
				st.last_bits,
				ctx.elapsed().as_secs_f64()
			);
			Self::lift(st, basis);
			return if ctx.should_stop() { Step::Done } else { Step::Continue };
		}
		// Group a few BKZ tours into this step so the host and worker do not
		// transfer the full basis after every short early tour.
		let step_start = std::time::Instant::now();
		let step_slice = std::time::Duration::from_secs(30);
		while !ctx.should_stop() && step_start.elapsed() < step_slice {
			let before = {
				sync(&mut st.ws);
				approx_potential(&st.ws)
			};
			let _ = bkz_tour(&mut st.ws, st.beta, DELTA, ETA, GH_FACTOR, REFRESH_OPS, &mut stop);
			let after = {
				sync(&mut st.ws);
				approx_potential(&st.ws)
			};
			let gain_bits = (before - after) / core::f64::consts::LN_2;
			let lnq = (Q as f64).ln();
			let cum = (lnq * (st.s as f64) * ((2 * st.s) as f64 - 1.0 - (st.s as f64 - 1.0) / 2.0) -
				after) / core::f64::consts::LN_2;
			eprintln!(
				"[submission] beta={} gain_bits={:.1} total={:.1} eta={:.1}s",
				st.beta,
				gain_bits,
				cum,
				ctx.elapsed().as_secs_f64()
			);
			st.tours_at_beta += 1;
			let beta_cap = BETA_MAX.min(2 * st.s);
			let ready = if st.beta < 38 {
				gain_bits < 1.0 || st.tours_at_beta >= TOURS_PER_BETA
			} else {
				st.tours_at_beta >= TOURS_PER_BETA && gain_bits < HIGH_BETA_GAIN_FLOOR
			};
			if ready && st.beta < beta_cap {
				st.beta = (st.beta + BETA_STEP).min(beta_cap);
				st.tours_at_beta = 0;
			}
			if ctx.should_stop() {
				break;
			}
		}
		Self::lift(st, basis);
		if ctx.should_stop() {
			Step::Done
		} else {
			Step::Continue
		}
	}
}

fn approx_potential(ws: &Workspace) -> f64 {
	let d = ws.dim();
	ws.r.iter().enumerate().map(|(i, &r)| (d - 1 - i) as f64 * 0.5 * r.ln()).sum()
}
