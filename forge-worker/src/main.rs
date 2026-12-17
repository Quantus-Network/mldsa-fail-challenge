//! The forgery contestant's process. `forge` starts it with two pipes,
//! requests on standard input and replies on standard output
//! (`runner::forge_worker`), and it holds nothing else of the run: not the
//! candidate stream, not a path to the scored file. This is the one binary
//! that links the `forgery-submission` crate, so the workflow builds and runs
//! it sandboxed and trusts nothing it does beyond the bounded frames it replies
//! with. Forgers must print to standard error: standard output is the protocol.

use std::{
	io::{self, BufWriter},
	process::ExitCode,
};

use runner::forge_worker::serve_forger;

fn main() -> ExitCode {
	let served = forger().and_then(|forger| {
		let replies = BufWriter::with_capacity(1 << 20, io::stdout().lock());
		serve_forger(forger, io::stdin(), replies).map_err(|e| e.to_string())
	});
	match served {
		Ok(()) => ExitCode::SUCCESS,
		Err(message) => {
			eprintln!("forge-worker: {message}");
			ExitCode::from(2)
		},
	}
}

/// The contestant's forger. Only the sandboxed build in forgery.yml enables the
/// `submission` feature; any other build of this binary refuses to run.
#[cfg(feature = "submission")]
fn forger() -> Result<impl qp_rusty_crystals_lattice_attack::forgery::Forger, String> {
	Ok(forgery_submission::forger())
}

#[cfg(not(feature = "submission"))]
fn forger() -> Result<no_submission::NoSubmission, String> {
	Err("built without the `submission` feature, so there is no forger to run".into())
}

#[cfg(not(feature = "submission"))]
mod no_submission {
	use qp_rusty_crystals_lattice_attack::{
		forgery::{Candidate, Forger},
		Step, StepContext,
	};

	/// Uninhabited: stands in for the forger type so that the worker still
	/// compiles, and is linted, without linking the submission.
	pub enum NoSubmission {}

	impl Forger for NoSubmission {
		fn name(&self) -> String {
			match *self {}
		}

		fn step(&mut self, _: &mut Candidate, _: &StepContext) -> Step {
			match *self {}
		}
	}
}
