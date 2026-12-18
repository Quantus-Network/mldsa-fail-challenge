//! The trusted side of a run. This binary never links the `key-recovery-submission`
//! crate: contestant code only ever runs inside `bench`.
//!
//! ```text
//! runner seed   --beacon FILE --commit HEX
//! runner sink   --seed HEX --secs S --basis OUT --meta OUT.json [--n N --m M]
//! runner verify --seed HEX --basis FILE --score OUT [--n N --m M]
//! ```
//!
//! `seed` verifies a drand beacon the workflow fetched (see `runner::drand`)
//! and mixes its randomness with the submission's commit. `sink` reads the
//! snapshot stream `bench` writes on its standard output and keeps the newest
//! basis that arrived by its own deadline: it is the only writer of the
//! scored file.
//! `verify` regenerates the instance from the seed and scores that file.

use std::{
	fs::{self, File},
	io::{self, Read, Write},
	path::Path,
	process::ExitCode,
	time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use qp_rusty_crystals_lattice_attack::{
	forgery::{Candidate, ForgeryInstance, B, FORGERY_MESSAGE, PUBLIC_KEY_BYTES, Z_LEN},
	verify::verify,
	Basis,
};
use runner::{
	derive_seed, digest,
	drand::{self, DEFAULT_CHAIN, MAX_BEACON_BYTES},
	sink::{collect, Ended, Options, DRAIN_WITHIN, START_WITHIN},
	write_json, Flags,
};

const USAGE: &str = "usage:
  runner seed         --beacon FILE --commit HEX
  runner sink         --seed HEX --secs S --basis OUT --meta OUT.json [--n N --m M]
  runner verify       --seed HEX --basis FILE --score OUT [--n N --m M]
  runner forge-sink   --secs S --z OUT --meta OUT.json
  runner forge-verify --public-key FILE --z FILE --score OUT";

fn main() -> ExitCode {
	let launched = Instant::now();
	let mut args = std::env::args().skip(1);
	let command = args.next().unwrap_or_default();
	let result = Flags::parse(args, USAGE).and_then(|flags| match command.as_str() {
		"seed" => seed(&flags),
		"sink" => sink(&flags, launched),
		"verify" => verify_file(&flags),
		"forge-sink" => forge_sink(&flags, launched),
		"forge-verify" => forge_verify(&flags),
		_ => Err(USAGE.to_string()),
	});
	match result {
		Ok(code) => code,
		Err(message) => {
			eprintln!("{message}");
			ExitCode::from(2)
		},
	}
}

/// Verifies the drand round in `--beacon` against the pinned chain and the
/// clock, then prints `{"round", "randomness", "seed"}` as JSON, the seed
/// being `runner::derive_seed(randomness, commit)`. Prints nothing on
/// standard output unless the beacon verifies.
fn seed(flags: &Flags) -> Result<ExitCode, String> {
	let path = flags.required("beacon")?;
	let commit = flags.hex("commit")?;
	let mut bytes = Vec::new();
	File::open(path)
		.and_then(|f| f.take(MAX_BEACON_BYTES as u64 + 1).read_to_end(&mut bytes))
		.map_err(|e| format!("{path}: {e}"))?;
	let now = SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.map_err(|e| format!("clock: {e}"))?
		.as_secs();
	let beacon = drand::verify(&DEFAULT_CHAIN, &bytes, now).map_err(|e| e.to_string())?;
	let seed = derive_seed(&beacon.randomness, &commit);
	println!(
		"{}",
		serde_json::json!({
			"round": beacon.round,
			"randomness": hex::encode(beacon.randomness),
			"seed": hex::encode(seed),
		})
	);
	Ok(ExitCode::SUCCESS)
}

/// Collects snapshots from standard input until the deadline, writes the
/// newest accepted one to `--basis` and what happened to `--meta`, then
/// drains the rest of the stream for at most [`DRAIN_WITHIN`]. Exits 1 if
/// no snapshot was accepted.
fn sink(flags: &Flags, launched: Instant) -> Result<ExitCode, String> {
	let instance = flags.instance()?;
	let secs: f64 = flags.number("secs")?.ok_or("--secs is required")?;
	let budget = Duration::try_from_secs_f64(secs).map_err(|e| format!("--secs: {e}"))?;
	let basis_path = Path::new(flags.required("basis")?);
	let meta_path = Path::new(flags.required("meta")?);

	let options = Options::for_basis(budget, START_WITHIN, instance.dim());
	let (outcome, drain) = collect(io::stdin(), launched, options);

	if let Some(bytes) = &outcome.basis {
		write_atomically(basis_path, bytes)?;
	}
	let error = match &outcome.ended {
		Ended::Protocol(e) => Some(e.as_str()),
		_ => None,
	};
	let meta = serde_json::json!({
		"budget_secs": secs,
		"start_secs": outcome.start_secs,
		"snapshots": outcome.snapshots,
		"rejected": outcome.rejected,
		"last_snapshot_secs": outcome.last_snapshot_secs,
		"basis_digest": outcome.basis.as_deref().map(digest),
		"basis_bytes": outcome.basis.as_ref().map(Vec::len),
		"ended": outcome.ended.label(),
		"error": error,
	});
	write_json(meta_path, &meta)?;
	println!(
		"sink: {} snapshots accepted, {} rejected, stream {}{}",
		outcome.snapshots,
		outcome.rejected,
		outcome.ended.label(),
		error.map(|e| format!(" ({e})")).unwrap_or_default()
	);
	if !drain.finish(DRAIN_WITHIN) {
		println!("sink: the stream was still open {} s later; abandoned", DRAIN_WITHIN.as_secs());
	}

	Ok(if outcome.basis.is_some() {
		ExitCode::SUCCESS
	} else {
		eprintln!("sink: no snapshot accepted, nothing written to {}", basis_path.display());
		ExitCode::from(1)
	})
}

/// Writes through `PATH.tmp` and a rename, so the path never holds a
/// partial file.
fn write_atomically(path: &Path, bytes: &[u8]) -> Result<(), String> {
	let mut tmp = path.as_os_str().to_owned();
	tmp.push(".tmp");
	let tmp = Path::new(&tmp);
	let describe = |e: io::Error| format!("{}: {e}", path.display());
	let mut file = File::create(tmp).map_err(describe)?;
	file.write_all(bytes).and_then(|()| file.sync_all()).map_err(describe)?;
	fs::rename(tmp, path).map_err(describe)
}

fn verify_file(flags: &Flags) -> Result<ExitCode, String> {
	let instance = flags.instance()?;
	let basis_path = flags.required("basis")?;
	let score_path = Path::new(flags.required("score")?);
	let bytes = fs::read(basis_path).map_err(|e| format!("{basis_path}: {e}"))?;
	let basis = Basis::read_binary(bytes.as_slice(), instance.dim())
		.map_err(|e| format!("{basis_path}: {e}"))?;

	let outcome = verify(&instance, &basis);
	let mut score = serde_json::Map::new();
	score.insert("instance".into(), serde_json::to_value(instance.descriptor()).unwrap());
	score.insert("basis_bytes".into(), bytes.len().into());
	score.insert("basis_digest".into(), digest(&bytes).into());
	match &outcome {
		Ok(s) => {
			score.insert("status".into(), "accepted".into());
			if let serde_json::Value::Object(fields) = serde_json::to_value(s).unwrap() {
				score.extend(fields);
			}
			println!(
				"accepted: {:.3} bits, β_eff {}",
				s.score_bits,
				s.effective_block_size
					.map(|b| format!("{b:.1}"))
					.unwrap_or_else(|| "< LLL".into())
			);
		},
		Err(r) => {
			score.insert("status".into(), "rejected".into());
			score.insert("rejection".into(), r.to_string().into());
			println!("rejected: {r}");
		},
	}
	write_json(score_path, &score)?;
	Ok(if outcome.is_ok() { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

/// The forgery-track sink: collects candidate `z` frames from standard input
/// until the deadline, writes the newest well-formed one to `--z` and what
/// happened to `--meta`. Shape only is checked here, as in [`sink`]; whether
/// `z` is a valid, scored forgery is decided by [`forge_verify`]. Exits 1 if
/// nothing well-formed arrived.
fn forge_sink(flags: &Flags, launched: Instant) -> Result<ExitCode, String> {
	let secs: f64 = flags.number("secs")?.ok_or("--secs is required")?;
	let budget = Duration::try_from_secs_f64(secs).map_err(|e| format!("--secs: {e}"))?;
	let z_path = Path::new(flags.required("z")?);
	let meta_path = Path::new(flags.required("meta")?);

	let options = Options::for_candidate(budget, START_WITHIN, Z_LEN);
	let (outcome, drain) = collect(io::stdin(), launched, options);

	if let Some(bytes) = &outcome.basis {
		write_atomically(z_path, bytes)?;
	}
	let error = match &outcome.ended {
		Ended::Protocol(e) => Some(e.as_str()),
		_ => None,
	};
	let meta = serde_json::json!({
		"budget_secs": secs,
		"start_secs": outcome.start_secs,
		"snapshots": outcome.snapshots,
		"rejected": outcome.rejected,
		"last_snapshot_secs": outcome.last_snapshot_secs,
		"z_digest": outcome.basis.as_deref().map(digest),
		"z_bytes": outcome.basis.as_ref().map(Vec::len),
		"ended": outcome.ended.label(),
		"error": error,
	});
	write_json(meta_path, &meta)?;
	println!(
		"forge-sink: {} candidates accepted, {} rejected, stream {}{}",
		outcome.snapshots,
		outcome.rejected,
		outcome.ended.label(),
		error.map(|e| format!(" ({e})")).unwrap_or_default()
	);
	if !drain.finish(DRAIN_WITHIN) {
		println!(
			"forge-sink: the stream was still open {} s later; abandoned",
			DRAIN_WITHIN.as_secs()
		);
	}

	Ok(if outcome.basis.is_some() {
		ExitCode::SUCCESS
	} else {
		eprintln!("forge-sink: no candidate accepted, nothing written to {}", z_path.display());
		ExitCode::from(1)
	})
}

/// Judges the candidate in `--z` against the public key in `--public-key` and
/// the fixed message, and writes the score to `--score`. Exits 1 unless `z`
/// satisfies the ML-DSA high-bits relation; a valid signature additionally
/// needs `valid_signature` (the strict `‖z‖∞ < B` check).
fn forge_verify(flags: &Flags) -> Result<ExitCode, String> {
	let z_path = flags.required("z")?;
	let public_key_path = flags.required("public-key")?;
	let score_path = Path::new(flags.required("score")?);
	let bytes = fs::read(z_path).map_err(|e| format!("{z_path}: {e}"))?;
	let candidate =
		Candidate::read_binary(bytes.as_slice(), Z_LEN).map_err(|e| format!("{z_path}: {e}"))?;
	let public_key = fs::read(public_key_path).map_err(|e| format!("{public_key_path}: {e}"))?;
	let public_key: [u8; PUBLIC_KEY_BYTES] = public_key
		.as_slice()
		.try_into()
		.map_err(|_| format!("{public_key_path}: expected {PUBLIC_KEY_BYTES} bytes"))?;

	let instance = ForgeryInstance::from_public_key(public_key);
	let outcome = instance.judge(&candidate);
	let mut score = serde_json::Map::new();
	score.insert("track".into(), "forgery".into());
	score.insert("public_key_digest".into(), digest(instance.public_key()).into());
	score.insert("message".into(), hex::encode(FORGERY_MESSAGE).into());
	score.insert("bound_b".into(), B.into());
	score.insert("z_bytes".into(), bytes.len().into());
	score.insert("z_digest".into(), digest(&bytes).into());
	match &outcome {
		Ok(s) => {
			score.insert("status".into(), "accepted".into());
			if let serde_json::Value::Object(fields) = serde_json::to_value(s).unwrap() {
				score.extend(fields);
			}
			println!(
				"accepted: excess_inf {}, max |z| {}, {}",
				s.excess_inf,
				s.max_abs,
				if s.valid_signature { "a valid signature" } else { "over the strict norm" }
			);
		},
		Err(r) => {
			score.insert("status".into(), "rejected".into());
			score.insert("rejection".into(), r.to_string().into());
			println!("rejected: {r}");
		},
	}
	write_json(score_path, &score)?;
	Ok(if outcome.is_ok() { ExitCode::SUCCESS } else { ExitCode::from(1) })
}
