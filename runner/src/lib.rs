//! Command-line plumbing shared by the trusted `runner` binary and the
//! `bench` host, the snapshot stream between them and the trusted sink that
//! ends it, and the protocol between `bench` and the submission-linked
//! `bench-worker`. Nothing here depends on contestant code.

pub mod drand;
pub mod forge_worker;
pub mod sink;
pub mod stream;
pub mod worker;

use std::{
	collections::HashMap,
	fs::File,
	io::{BufWriter, Write},
	path::Path,
};

use qp_rusty_crystals_dilithium::fips202::{
	shake256_absorb, shake256_finalize, shake256_squeeze, Shake256State,
};
use qp_rusty_crystals_lattice_attack::{Instance, Variant};

pub const VARIANT: Variant = Variant::MlDsa44;

/// SHAKE256 of `bytes`, 32 bytes as hex: how the sink and the verifier name
/// the basis file they agree on.
pub fn digest(bytes: &[u8]) -> String {
	let mut state = Shake256State::default();
	shake256_absorb(&mut state, bytes);
	shake256_finalize(&mut state);
	let mut out = [0u8; 32];
	shake256_squeeze(&mut out, &mut state);
	hex::encode(out)
}

const SEED_DOMAIN: &[u8] = b"mldsa.fail/seed/v1";

/// `SHAKE256(domain ‖ len(randomness) ‖ randomness ‖ len(commit) ‖ commit)`,
/// lengths as 8 bytes little-endian.
pub fn derive_seed(randomness: &[u8], commit: &[u8]) -> [u8; 32] {
	let mut state = Shake256State::default();
	shake256_absorb(&mut state, SEED_DOMAIN);
	for bytes in [randomness, commit] {
		shake256_absorb(&mut state, &(bytes.len() as u64).to_le_bytes());
		shake256_absorb(&mut state, bytes);
	}
	shake256_finalize(&mut state);
	let mut out = [0u8; 32];
	shake256_squeeze(&mut out, &mut state);
	out
}

/// `--key value` pairs; a flag without a value holds `"true"`.
pub struct Flags {
	values: HashMap<String, String>,
	usage: &'static str,
}

impl Flags {
	pub fn parse(args: impl Iterator<Item = String>, usage: &'static str) -> Result<Flags, String> {
		let mut values = HashMap::new();
		let mut args = args.peekable();
		while let Some(flag) = args.next() {
			let key =
				flag.strip_prefix("--").ok_or_else(|| format!("unexpected {flag}\n{usage}"))?;
			let value = match args.peek() {
				Some(next) if !next.starts_with("--") => args.next().unwrap(),
				_ => "true".to_string(),
			};
			values.insert(key.to_string(), value);
		}
		Ok(Flags { values, usage })
	}

	pub fn get(&self, key: &str) -> Option<&str> {
		self.values.get(key).map(String::as_str)
	}

	pub fn required(&self, key: &str) -> Result<&str, String> {
		self.get(key).ok_or_else(|| format!("--{key} is required\n{}", self.usage))
	}

	pub fn number<T: std::str::FromStr>(&self, key: &str) -> Result<Option<T>, String>
	where
		T::Err: std::fmt::Display,
	{
		self.get(key)
			.map(|v| v.parse().map_err(|e| format!("--{key}: {e}")))
			.transpose()
	}

	pub fn hex(&self, key: &str) -> Result<Vec<u8>, String> {
		hex::decode(self.required(key)?.trim_start_matches("0x"))
			.map_err(|e| format!("--{key}: {e}"))
	}

	pub fn seed(&self) -> Result<[u8; 32], String> {
		self.hex("seed")?
			.try_into()
			.map_err(|_| "--seed must be 32 bytes of hex".to_string())
	}

	/// The full ML-DSA-44 lattice unless `--n` and `--m` ask for a smaller
	/// instance of the same shape.
	pub fn instance(&self) -> Result<Instance, String> {
		let seed = self.seed()?;
		match (self.number("n")?, self.number("m")?) {
			(None, None) => Ok(Instance::full(VARIANT, seed)),
			(Some(n), Some(m)) =>
				Instance::generate(VARIANT, seed, n, m).map_err(|e| format!("instance: {e}")),
			_ => Err("--n and --m go together".to_string()),
		}
	}
}

pub fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), String> {
	let mut w = BufWriter::new(File::create(path).map_err(|e| format!("{}: {e}", path.display()))?);
	serde_json::to_writer(&mut w, value)
		.map_err(std::io::Error::from)
		.and_then(|()| w.flush())
		.map_err(|e| format!("{}: {e}", path.display()))
}
