//! The contestant's forger. Everything in this crate is yours to change,
//! including dependencies; nothing outside it is part of a submission.
//!
//! The runner calls [`forger`] once per run with the public key derived for
//! this submission, then calls `step` repeatedly, starting from the all-zero
//! candidate, until the budget is spent. The candidate left by the last step
//! that returned in time is judged and scored. See `CHALLENGE-FORGERY.md` at
//! the repository root for the contract.

use qp_rusty_crystals_lattice_attack::{
	forgery::{Candidate, Forger, ForgeryInstance},
	Step, StepContext,
};

/// Builds the forger the runner times. `instance` carries the derived public
/// key `(A, t)` and the fixed message; this starter does not change the
/// candidate. Any method of filling it in is allowed.
pub fn forger(instance: &ForgeryInstance) -> impl Forger {
	Starter { public_key: *instance.public_key() }
}

struct Starter {
	public_key: [u8; qp_rusty_crystals_lattice_attack::forgery::PUBLIC_KEY_BYTES],
}

impl Forger for Starter {
	fn name(&self) -> String {
		format!("starter-{:02x}", self.public_key[0])
	}

	fn step(&mut self, _candidate: &mut Candidate, _ctx: &StepContext) -> Step {
		Step::Done
	}
}
