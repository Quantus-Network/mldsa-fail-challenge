//! The drand beacon behind every seed: only a round signed by the pinned
//! chain, carrying the randomness that signature implies, and scheduled close
//! to the present, is accepted. The fixtures are rounds served by
//! api.drand.sh, byte for byte.

use std::process::Command;

use bls12_381::G1Affine;
use runner::{
	derive_seed,
	drand::{verify, Chain, Error, DEFAULT_CHAIN, MAX_BEACON_BYTES},
};
use serde_json::Value;
use sha2::{Digest, Sha256};

const ROUND_6732545: &[u8] = include_bytes!("fixtures/drand/default-6732545.json");
const ROUND_6732544: &[u8] = include_bytes!("fixtures/drand/default-6732544.json");
const QUICKNET: &[u8] = include_bytes!("fixtures/drand/quicknet.json");

/// When the default chain publishes `round`, from its published genesis and
/// period, written out here rather than taken from the code under test.
fn round_time(round: u64) -> u64 {
	1_595_431_050 + (round - 1) * 30
}

const ROUND: u64 = 6_732_545;

fn at(offset: i64) -> u64 {
	round_time(ROUND).checked_add_signed(offset).unwrap()
}

fn field(bytes: &[u8], name: &str) -> String {
	let value: Value = serde_json::from_slice(bytes).unwrap();
	value[name].as_str().unwrap().to_string()
}

/// `bytes` with `name` set to `value`, or removed when `value` is `None`.
fn edited(bytes: &[u8], name: &str, value: Option<Value>) -> Vec<u8> {
	let mut beacon: Value = serde_json::from_slice(bytes).unwrap();
	let fields = beacon.as_object_mut().unwrap();
	match value {
		Some(v) => fields.insert(name.to_string(), v),
		None => fields.remove(name),
	};
	serde_json::to_vec(&beacon).unwrap()
}

fn sha256_hex(bytes: &[u8]) -> String {
	hex::encode(Sha256::digest(bytes))
}

#[test]
fn seed_derivation_is_unchanged() {
	// Computed by `runner seed --randomness … --commit …` at main 2338604,
	// before the beacon was verified: the seed formula must not move.
	let randomness =
		hex::decode("4cf5b6657da4f618134164f34af3818e186aa2688504e14f2acbcf163ade7b2b").unwrap();
	let commit = hex::decode("2338604c0ffee000000000000000000000000000").unwrap();
	assert_eq!(
		hex::encode(derive_seed(&randomness, &commit)),
		"5a507f590dd67cef4b34ab270c891ee8261e722fbdabb9cb4c9054dc6d0888db"
	);
}

#[test]
fn a_real_round_is_accepted() {
	let beacon = verify(&DEFAULT_CHAIN, ROUND_6732545, at(10)).unwrap();
	assert_eq!(beacon.round, ROUND);
	assert_eq!(hex::encode(beacon.randomness), field(ROUND_6732545, "randomness"));

	let previous = verify(&DEFAULT_CHAIN, ROUND_6732544, round_time(ROUND - 1)).unwrap();
	assert_eq!(previous.round, ROUND - 1);
	assert_eq!(hex::encode(previous.randomness), field(ROUND_6732544, "randomness"));
}

#[test]
fn a_flipped_signature_bit_is_refused() {
	let mut signature = hex::decode(field(ROUND_6732545, "signature")).unwrap();
	*signature.last_mut().unwrap() ^= 1;
	// Randomness follows the forged signature, so only the signature is wrong.
	let beacon = edited(ROUND_6732545, "signature", Some(hex::encode(&signature).into()));
	let beacon = edited(&beacon, "randomness", Some(sha256_hex(&signature).into()));
	assert!(matches!(verify(&DEFAULT_CHAIN, &beacon, at(10)), Err(Error::Signature)));
}

#[test]
fn a_wrong_previous_signature_is_refused() {
	let other = field(ROUND_6732544, "previous_signature");
	let beacon = edited(ROUND_6732545, "previous_signature", Some(other.into()));
	assert!(matches!(verify(&DEFAULT_CHAIN, &beacon, at(10)), Err(Error::Signature)));
}

#[test]
fn randomness_that_is_not_the_signature_hash_is_refused() {
	let other = field(ROUND_6732544, "randomness");
	let beacon = edited(ROUND_6732545, "randomness", Some(other.into()));
	assert!(matches!(verify(&DEFAULT_CHAIN, &beacon, at(10)), Err(Error::Randomness)));
}

#[test]
fn another_key_is_refused() {
	let other = Chain { public_key: G1Affine::generator().to_compressed(), ..DEFAULT_CHAIN };
	assert!(matches!(verify(&other, ROUND_6732545, at(10)), Err(Error::Signature)));
}

#[test]
fn a_beacon_from_another_scheme_is_refused() {
	// quicknet: unchained, signatures on G1, no previous signature.
	assert!(matches!(verify(&DEFAULT_CHAIN, QUICKNET, at(10)), Err(Error::Malformed(_))));
}

#[test]
fn a_stale_round_is_refused() {
	assert!(matches!(
		verify(&DEFAULT_CHAIN, ROUND_6732545, at(61)),
		Err(Error::Stale { round: ROUND, .. })
	));
}

#[test]
fn a_round_at_the_edge_is_accepted() {
	assert_eq!(verify(&DEFAULT_CHAIN, ROUND_6732545, at(60)).unwrap().round, ROUND);
	assert_eq!(verify(&DEFAULT_CHAIN, ROUND_6732545, at(-5)).unwrap().round, ROUND);
}

#[test]
fn a_future_round_is_refused() {
	assert!(matches!(
		verify(&DEFAULT_CHAIN, ROUND_6732545, at(-6)),
		Err(Error::Ahead { round: ROUND, .. })
	));
}

#[test]
fn malformed_beacons_are_refused() {
	let text = std::str::from_utf8(ROUND_6732545).unwrap();
	let signature = field(ROUND_6732545, "signature");
	let cases: Vec<(&str, Vec<u8>)> = vec![
		("missing round", edited(ROUND_6732545, "round", None)),
		("round zero", edited(ROUND_6732545, "round", Some(0.into()))),
		("round as text", edited(ROUND_6732545, "round", Some(ROUND.to_string().into()))),
		(
			"duplicate round",
			text.replacen("{\"round\":6732545,", "{\"round\":6732545,\"round\":6732544,", 1)
				.into_bytes(),
		),
		("bad hex", edited(ROUND_6732545, "signature", Some(signature.replace('9', "z").into()))),
		("short signature", edited(ROUND_6732545, "signature", Some(signature[2..].into()))),
		(
			"short randomness",
			edited(
				ROUND_6732545,
				"randomness",
				Some(field(ROUND_6732545, "randomness")[2..].into()),
			),
		),
		("not json", b"round 6732545".to_vec()),
	];
	for (name, beacon) in cases {
		let result = verify(&DEFAULT_CHAIN, &beacon, at(10));
		assert!(matches!(result, Err(Error::Malformed(_))), "{name}: {result:?}");
	}
}

#[test]
fn an_oversized_beacon_is_refused() {
	let mut beacon = ROUND_6732545.to_vec();
	beacon.resize(MAX_BEACON_BYTES + 1, b' ');
	assert!(matches!(verify(&DEFAULT_CHAIN, &beacon, at(10)), Err(Error::TooLarge)));
	beacon.truncate(MAX_BEACON_BYTES);
	assert_eq!(verify(&DEFAULT_CHAIN, &beacon, at(10)).unwrap().round, ROUND);
}

fn runner_seed(args: &[&str]) -> std::process::Output {
	Command::new(env!("CARGO_BIN_EXE_runner"))
		.arg("seed")
		.args(args)
		.output()
		.unwrap()
}

#[test]
fn runner_seed_refuses_a_stale_beacon() {
	let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/drand/default-6732545.json");
	let output =
		runner_seed(&["--beacon", path, "--commit", "2338604c0ffee000000000000000000000000000"]);
	assert!(!output.status.success());
	assert!(output.stdout.is_empty(), "{}", String::from_utf8_lossy(&output.stdout));
	let stderr = String::from_utf8_lossy(&output.stderr);
	assert!(stderr.contains("6732545") && stderr.contains("stale"), "{stderr}");
}

#[test]
fn runner_seed_no_longer_takes_unverified_randomness() {
	let output = runner_seed(&[
		"--randomness",
		"4cf5b6657da4f618134164f34af3818e186aa2688504e14f2acbcf163ade7b2b",
		"--commit",
		"2338604c0ffee000000000000000000000000000",
	]);
	assert!(!output.status.success());
	assert!(output.stdout.is_empty(), "{}", String::from_utf8_lossy(&output.stdout));
}
