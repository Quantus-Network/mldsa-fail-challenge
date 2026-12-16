//! The `bench` host as a process: it starts its worker and refuses to run
//! without one.

use std::{
	fs,
	process::{Command, Stdio},
};

use runner::stream::{max_frame_len, read_header, read_snapshot};

const INSTANCE: [&str; 6] = [
	"--seed",
	"abababababababababababababababababababababababababababababababab",
	"--n",
	"8",
	"--m",
	"6",
];

fn bench() -> Command {
	let mut command = Command::new(env!("CARGO_BIN_EXE_bench"));
	command.args(INSTANCE).args(["--secs", "1"]).stderr(Stdio::piped());
	command
}

#[test]
fn a_worker_that_never_answers_fails_the_run_before_any_snapshot_but_the_start() {
	// `true` is found on PATH; its location differs between platforms.
	let output = bench().args(["--basis", "-", "--worker", "true"]).output().unwrap();
	let stderr = String::from_utf8_lossy(&output.stderr);
	assert_eq!(output.status.code(), Some(2), "stderr:\n{stderr}");
	assert!(stderr.contains("worker"), "stderr:\n{stderr}");
	// The stream was opened before the worker, and holds nothing more than
	// its header: the starting basis is only delivered once a reducer exists.
	let mut wire = output.stdout.as_slice();
	assert!(read_header(&mut wire).unwrap());
	assert_eq!(read_snapshot(&mut wire, max_frame_len(14)).unwrap(), None);
}

#[test]
fn a_missing_worker_is_reported() {
	let missing = std::env::temp_dir().join(format!("no-such-worker-{}", std::process::id()));
	let basis = std::env::temp_dir().join(format!("bench-missing-{}.bin", std::process::id()));
	let output = bench()
		.arg("--basis")
		.arg(&basis)
		.arg("--worker")
		.arg(&missing)
		.stdout(Stdio::piped())
		.output()
		.unwrap();
	let stderr = String::from_utf8_lossy(&output.stderr);
	assert_eq!(output.status.code(), Some(2), "stderr:\n{stderr}");
	assert!(stderr.contains(missing.to_str().unwrap()), "stderr:\n{stderr}");
	assert!(!basis.exists(), "{} was written", basis.display());
	let _ = fs::remove_file(basis);
}
