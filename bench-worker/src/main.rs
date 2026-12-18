//! The contestant's process. `bench` starts it with two pipes, requests on
//! standard input and replies on standard output (`runner::worker`), and it
//! holds nothing else of the run: not the seed, not the snapshot stream.
//! This is the one binary that links the `key-recovery-submission` crate, so the
//! workflow builds and runs it sandboxed and trusts nothing it does beyond
//! the bounded frames it replies with. Reducers must print to standard
//! error: standard output is the protocol.

use std::{
	io::{self, BufWriter},
	process::ExitCode,
};

use runner::worker::serve;

fn main() -> ExitCode {
	let served = reducer().and_then(|reducer| {
		let replies = BufWriter::with_capacity(1 << 20, io::stdout().lock());
		serve(reducer, io::stdin(), replies).map_err(|e| e.to_string())
	});
	match served {
		Ok(()) => ExitCode::SUCCESS,
		Err(message) => {
			eprintln!("bench-worker: {message}");
			ExitCode::from(2)
		},
	}
}

/// The contestant's reducer. Only the sandboxed build in benchmark.yml enables
/// the `submission` feature; any other build of this binary refuses to run.
#[cfg(feature = "submission")]
fn reducer() -> Result<impl qp_rusty_crystals_lattice_attack::Reducer, String> {
	Ok(key_recovery_submission::reducer())
}

#[cfg(not(feature = "submission"))]
fn reducer() -> Result<no_submission::NoSubmission, String> {
	Err("built without the `submission` feature, so there is no reducer to run".into())
}

#[cfg(not(feature = "submission"))]
mod no_submission {
	use qp_rusty_crystals_lattice_attack::{Basis, Reducer, Step, StepContext};

	/// Uninhabited: stands in for the reducer type so that the worker still
	/// compiles, and is linted, without linking the submission.
	pub enum NoSubmission {}

	impl Reducer for NoSubmission {
		fn name(&self) -> String {
			match *self {}
		}

		fn step(&mut self, _: &mut Basis, _: &StepContext) -> Step {
			match *self {}
		}
	}
}
