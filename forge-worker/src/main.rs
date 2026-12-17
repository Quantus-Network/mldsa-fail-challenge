//! The forgery contestant's process. `forge` starts it with two pipes,
//! requests on standard input and replies on standard output
//! (`runner::forge_worker`), and it holds nothing else of the run: not the
//! candidate stream, not a path to the scored file. This is the one binary
//! that links the `forgery-submission` crate, so the workflow builds and runs
//! it sandboxed and trusts nothing it does beyond the bounded frames it replies
//! with. Forgers must print to standard error: standard output is the protocol.

use std::process::ExitCode;

#[cfg(feature = "submission")]
use std::io::{self, BufWriter};

#[cfg(feature = "submission")]
use runner::forge_worker::serve_forger;

fn main() -> ExitCode {
	match run() {
		Ok(()) => ExitCode::SUCCESS,
		Err(message) => {
			eprintln!("forge-worker: {message}");
			ExitCode::from(2)
		},
	}
}

/// Only the sandboxed build in forgery.yml enables the `submission` feature;
/// any other build of this binary refuses to run.
#[cfg(feature = "submission")]
fn run() -> Result<(), String> {
	let replies = BufWriter::with_capacity(1 << 20, io::stdout().lock());
	serve_forger(forgery_submission::forger, io::stdin(), replies).map_err(|e| e.to_string())
}

#[cfg(not(feature = "submission"))]
fn run() -> Result<(), String> {
	Err("built without the `submission` feature, so there is no forger to run".into())
}
