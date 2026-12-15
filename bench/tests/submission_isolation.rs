//! Contestant code must only ever be built by `benchmark.yml`, inside the
//! sandbox. These tests pin the structure that makes that true for every
//! command run without `bench`'s `submission` feature: `submission` is not a
//! workspace member, and only that feature links it.

use std::process::{Command, Output};

const WORKSPACE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/..");

fn cargo(args: &[&str]) -> Output {
	Command::new(env!("CARGO"))
		.args(args)
		.current_dir(WORKSPACE)
		.output()
		.expect("cannot run cargo")
}

/// Package names from `cargo tree --prefix none` output, one per line.
fn tree_packages(args: &[&str]) -> Vec<String> {
	let output = cargo(&[&["tree", "--locked", "--prefix", "none"], args].concat());
	assert!(
		output.status.success(),
		"cargo tree {args:?} failed:\n{}",
		String::from_utf8_lossy(&output.stderr)
	);
	String::from_utf8(output.stdout)
		.expect("cargo tree output is not UTF-8")
		.lines()
		.filter_map(|line| line.split_whitespace().next())
		.map(str::to_owned)
		.collect()
}

#[test]
fn submission_is_not_a_workspace_member() {
	let members = tree_packages(&["--workspace", "--depth", "0"]);
	assert!(members.contains(&"bench".to_owned()), "members: {members:?}");
	assert!(!members.contains(&"submission".to_owned()), "members: {members:?}");
}

#[test]
fn default_features_never_reach_submission() {
	let packages = tree_packages(&["--workspace", "-e", "normal,build,dev"]);
	assert!(packages.contains(&"bench".to_owned()), "packages: {packages:?}");
	assert!(!packages.contains(&"submission".to_owned()), "packages: {packages:?}");
}

#[test]
fn submission_feature_links_it() {
	let packages = tree_packages(&["-p", "bench", "-F", "submission", "-e", "normal"]);
	assert!(packages.contains(&"submission".to_owned()), "packages: {packages:?}");
}

/// Under `--features submission` the binary links the submission and this
/// assertion does not apply.
#[cfg(not(feature = "submission"))]
#[test]
fn bench_without_feature_exits_2() {
	let basis = std::env::temp_dir().join(format!("bench-isolation-{}.bin", std::process::id()));
	let output = Command::new(env!("CARGO_BIN_EXE_bench"))
		.args(["--seed", &"ab".repeat(32), "--secs", "1", "--n", "8", "--m", "6", "--basis"])
		.arg(&basis)
		.output()
		.expect("cannot run bench");
	let stderr = String::from_utf8_lossy(&output.stderr);
	assert_eq!(output.status.code(), Some(2), "stderr:\n{stderr}");
	assert!(stderr.contains("built without the `submission` feature"), "stderr:\n{stderr}");
	assert!(!basis.exists(), "{} was written", basis.display());
}
