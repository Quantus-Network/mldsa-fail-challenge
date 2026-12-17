//! Forgery contestant code must only ever be built by `forgery.yml`, inside the
//! sandbox, and only ever run in `forge-worker`. These tests pin the structure
//! that makes that true for every command run without `forge-worker`'s
//! `submission` feature: `forgery-submission` is not a workspace member, only
//! that feature links it, and the `forge` host has no path to it at all.

use std::process::{Command, Output, Stdio};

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
fn forgery_submission_is_not_a_workspace_member() {
	let members = tree_packages(&["--workspace", "--depth", "0"]);
	assert!(members.contains(&"forge-worker".to_owned()), "members: {members:?}");
	assert!(!members.contains(&"forgery-submission".to_owned()), "members: {members:?}");
}

#[test]
fn default_features_never_reach_forgery_submission() {
	let packages = tree_packages(&["--workspace", "-e", "normal,build,dev"]);
	assert!(packages.contains(&"forge-worker".to_owned()), "packages: {packages:?}");
	assert!(!packages.contains(&"forgery-submission".to_owned()), "packages: {packages:?}");
}

#[test]
fn submission_feature_links_it_into_the_worker_only() {
	let packages = tree_packages(&["-p", "forge-worker", "-F", "submission", "-e", "normal"]);
	assert!(packages.contains(&"forgery-submission".to_owned()), "packages: {packages:?}");
	// The host has no feature to enable and no optional dependency to reach.
	let packages = tree_packages(&["-p", "forge", "-e", "normal,build,dev"]);
	assert!(packages.contains(&"forge".to_owned()), "packages: {packages:?}");
	assert!(!packages.contains(&"forgery-submission".to_owned()), "packages: {packages:?}");
	let manifest = std::fs::read_to_string(format!("{WORKSPACE}/forge/Cargo.toml")).unwrap();
	assert!(
		!manifest.contains("forgery-submission =") && !manifest.contains("[features]"),
		"{manifest}"
	);
}

/// Under `--features submission` the binary links the submission and this
/// assertion does not apply.
#[cfg(not(feature = "submission"))]
#[test]
fn worker_without_feature_exits_2() {
	let output = Command::new(env!("CARGO_BIN_EXE_forge-worker"))
		.stdin(Stdio::null())
		.output()
		.expect("cannot run forge-worker");
	let stderr = String::from_utf8_lossy(&output.stderr);
	assert_eq!(output.status.code(), Some(2), "stderr:\n{stderr}");
	assert!(stderr.contains("built without the `submission` feature"), "stderr:\n{stderr}");
	assert!(output.stdout.is_empty(), "the worker answered without a forger");
}
