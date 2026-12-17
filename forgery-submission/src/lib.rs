//! The contestant's forger. Everything in this crate is yours to change,
//! including dependencies; nothing outside it is part of a submission.
//!
//! The runner calls [`forger`] once per run, then calls `step` repeatedly,
//! starting from the all-zero candidate, until the budget is spent. The
//! candidate `z` left by the last step that returned in time is judged and
//! scored. See `CHALLENGE-FORGERY.md` at the repository root for the fixed
//! instance, the rules and the scoring.

use qp_rusty_crystals_lattice_attack::{
	forgery::{Candidate, Forger, ForgeryInstance},
	Step, StepContext,
};

/// Builds the forger the runner times. The reference returns the free linear
/// solution to `Az ≡ c·2^D·t1`: a valid forgery, but one whose coefficients
/// fill `Z_q`, far over the bound `B`. Shortening it towards `‖z‖∞ < B` is the
/// challenge.
pub fn forger() -> impl Forger {
	FreeSolution { instance: ForgeryInstance::fixed() }
}

struct FreeSolution {
	instance: ForgeryInstance,
}

impl Forger for FreeSolution {
	fn name(&self) -> String {
		"free-solution".into()
	}

	fn step(&mut self, candidate: &mut Candidate, _ctx: &StepContext) -> Step {
		if let Some(z) = self.instance.particular_solution() {
			*candidate = z;
		}
		Step::Done
	}
}
