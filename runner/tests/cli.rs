//! The `runner` binary: `sink` writes what it accepted and its digest;
//! `verify` reports the digest of what it scored.

use std::{
	fs,
	io::Write,
	path::PathBuf,
	process::{Command, Stdio},
};

use qp_rusty_crystals_lattice_attack::{Instance, Variant};
use runner::{
	digest,
	stream::{write_header, write_snapshot},
};

const SEED_HEX: &str = "abababababababababababababababababababababababababababababababab";
const INSTANCE: [&str; 6] = ["--seed", SEED_HEX, "--n", "8", "--m", "6"];

fn scratch(name: &str) -> PathBuf {
	let dir = std::env::temp_dir().join(format!("runner-cli-{}-{name}", std::process::id()));
	fs::create_dir_all(&dir).unwrap();
	dir
}

fn start_basis_bytes() -> Vec<u8> {
	let instance = Instance::generate(Variant::MlDsa44, [0xab; 32], 8, 6).unwrap();
	let mut bytes = Vec::new();
	instance.start_basis().write_binary(&mut bytes).unwrap();
	bytes
}

fn runner() -> Command {
	Command::new(env!("CARGO_BIN_EXE_runner"))
}

#[test]
fn sink_writes_the_last_accepted_basis_and_its_digest() {
	let dir = scratch("sink");
	let basis = dir.join("basis.bin");
	let meta = dir.join("sink.json");
	let mut child = runner()
		.arg("sink")
		.args(INSTANCE)
		.args(["--secs", "30", "--basis"])
		.arg(&basis)
		.arg("--meta")
		.arg(&meta)
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.unwrap();

	let instance = Instance::generate(Variant::MlDsa44, [0xab; 32], 8, 6).unwrap();
	let mut reversed = instance.start_basis();
	reversed.rows.reverse();
	{
		let stdin = child.stdin.as_mut().unwrap();
		write_header(stdin).unwrap();
		write_snapshot(stdin, &instance.start_basis()).unwrap();
		write_snapshot(stdin, &reversed).unwrap();
		stdin.flush().unwrap();
	}
	drop(child.stdin.take());
	let output = child.wait_with_output().unwrap();
	assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));

	let mut expected = Vec::new();
	reversed.write_binary(&mut expected).unwrap();
	let written = fs::read(&basis).unwrap();
	assert_eq!(written, expected);

	let meta: serde_json::Value = serde_json::from_slice(&fs::read(&meta).unwrap()).unwrap();
	assert_eq!(meta["basis_digest"], digest(&written));
	assert_eq!(meta["basis_bytes"], written.len());
	assert_eq!(meta["snapshots"], 2);
	assert_eq!(meta["rejected"], 0);
	assert_eq!(meta["ended"], "eof");
	assert_eq!(meta["budget_secs"], 30.0);
	assert!(meta["last_snapshot_secs"].as_f64().unwrap() >= 0.0);
	assert!(!dir.join("basis.bin.tmp").exists());
}

#[test]
fn sink_with_nothing_accepted_writes_no_basis_and_fails() {
	let dir = scratch("sink-empty");
	let basis = dir.join("basis.bin");
	let meta = dir.join("sink.json");
	let mut child = runner()
		.arg("sink")
		.args(INSTANCE)
		.args(["--secs", "30", "--basis"])
		.arg(&basis)
		.arg("--meta")
		.arg(&meta)
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.unwrap();
	{
		let stdin = child.stdin.as_mut().unwrap();
		write_header(stdin).unwrap();
		// Wrong dimension: a 2 × 2 basis for an 15-dimensional instance.
		write_snapshot(
			stdin,
			&qp_rusty_crystals_lattice_attack::Basis::new(vec![vec![1, 0], vec![0, 1]]),
		)
		.unwrap();
	}
	drop(child.stdin.take());
	let output = child.wait_with_output().unwrap();
	assert_eq!(output.status.code(), Some(1), "{}", String::from_utf8_lossy(&output.stderr));
	assert!(!basis.exists());
	let meta: serde_json::Value = serde_json::from_slice(&fs::read(&meta).unwrap()).unwrap();
	assert_eq!(meta["snapshots"], 0);
	assert_eq!(meta["rejected"], 1);
	assert_eq!(meta["basis_digest"], serde_json::Value::Null);
}

#[test]
fn verify_reports_the_digest_of_the_scored_file() {
	let dir = scratch("verify");
	let basis = dir.join("basis.bin");
	let score = dir.join("score.json");
	let bytes = start_basis_bytes();
	fs::write(&basis, &bytes).unwrap();
	let output = runner()
		.arg("verify")
		.args(INSTANCE)
		.arg("--basis")
		.arg(&basis)
		.arg("--score")
		.arg(&score)
		.output()
		.unwrap();
	assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
	let score: serde_json::Value = serde_json::from_slice(&fs::read(&score).unwrap()).unwrap();
	assert_eq!(score["status"], "accepted");
	assert_eq!(score["basis_digest"], digest(&bytes));
	assert_eq!(score["basis_bytes"], bytes.len());
}

#[test]
fn digest_is_shake256_hex() {
	assert_eq!(digest(b"").len(), 64);
	assert_ne!(digest(b""), digest(b"x"));
	assert_eq!(digest(b""), "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f");
}
