//! Verification of a drand beacon before its randomness seeds an instance.
//!
//! The workflow fetches the latest round over HTTPS; nothing in that response
//! is trusted. A beacon is accepted only if its BLS signature verifies against
//! the pinned chain's public key, its randomness is the hash of that
//! signature, and its round is scheduled close to the present. Whoever
//! controls the response can then only replay a genuine round from the last
//! minute, not choose the seed.

use std::fmt;

use bls12_381::{
	hash_to_curve::{ExpandMsgXmd, HashToCurve},
	pairing, G1Affine, G2Affine, G2Projective,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// A beacon response is a few hundred bytes; anything past this is refused
/// unread.
pub const MAX_BEACON_BYTES: usize = 4096;

/// How long after its scheduled time a round is still accepted: covers the
/// fetch, its retries and a round boundary between fetch and check.
pub const MAX_AGE_SECS: u64 = 60;

/// How far before its scheduled time a round is accepted: covers the
/// runner's clock lagging drand's.
pub const MAX_AHEAD_SECS: u64 = 5;

/// A drand chain using the `pedersen-bls-chained` scheme: public key on G1,
/// signatures on G2, each round signing the previous round's signature.
#[derive(Clone, Copy, Debug)]
pub struct Chain {
	/// Compressed G1 point.
	pub public_key: [u8; 48],
	/// Unix time of round 1.
	pub genesis: u64,
	/// Seconds between rounds.
	pub period: u64,
}

/// The League of Entropy's default mainnet chain, hash
/// `8990e7a9aaed2ffed73dbd7092123d6f289930540d7651336225dc172e51b2ce`, as
/// served on 2026-12-16 by api.drand.sh, api3.drand.sh and
/// drand.cloudflare.com.
pub const DEFAULT_CHAIN: Chain = Chain {
	public_key: hex_48(
		b"868f005eb8e6e4ca0a47c8a77ceaa5309a47978a7c71bc5cce96366b5d7a569937c529eeda66c7293784a9402801af31",
	),
	genesis: 1_595_431_050,
	period: 30,
};

/// Domain separation tag of the chained scheme's hash to G2.
const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_";

/// A verified round.
#[derive(Debug)]
pub struct Beacon {
	pub round: u64,
	pub randomness: [u8; 32],
}

#[derive(Debug)]
pub enum Error {
	TooLarge,
	Malformed(String),
	/// The signature is not a valid point or does not verify against the
	/// chain's key over this round and previous signature.
	Signature,
	/// The randomness is not the SHA-256 of the signature.
	Randomness,
	Stale {
		round: u64,
		age_secs: u64,
	},
	Ahead {
		round: u64,
		ahead_secs: u64,
	},
}

impl fmt::Display for Error {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		match self {
			Error::TooLarge => write!(f, "drand beacon: more than {MAX_BEACON_BYTES} bytes"),
			Error::Malformed(e) => write!(f, "drand beacon: malformed: {e}"),
			Error::Signature =>
				write!(f, "drand beacon: signature does not verify against the pinned chain"),
			Error::Randomness =>
				write!(f, "drand beacon: randomness is not the hash of the signature"),
			Error::Stale { round, age_secs } => write!(
				f,
				"drand beacon: round {round} is stale, scheduled {age_secs} s ago (at most {MAX_AGE_SECS} s)"
			),
			Error::Ahead { round, ahead_secs } => write!(
				f,
				"drand beacon: round {round} is scheduled {ahead_secs} s in the future (at most {MAX_AHEAD_SECS} s)"
			),
		}
	}
}

/// The JSON drand's HTTP API serves for a round. Unknown fields are ignored;
/// a missing or repeated one is refused.
#[derive(Deserialize)]
struct Response {
	round: u64,
	randomness: String,
	signature: String,
	previous_signature: String,
}

/// Verifies `bytes`, a drand HTTP API response for one round of `chain`, at
/// Unix time `now`.
pub fn verify(chain: &Chain, bytes: &[u8], now: u64) -> Result<Beacon, Error> {
	if bytes.len() > MAX_BEACON_BYTES {
		return Err(Error::TooLarge);
	}
	let response: Response =
		serde_json::from_slice(bytes).map_err(|e| Error::Malformed(e.to_string()))?;
	if response.round == 0 {
		return Err(Error::Malformed("round 0".into()));
	}
	let signature: [u8; 96] = decode("signature", &response.signature)?;
	let previous: [u8; 96] = decode("previous_signature", &response.previous_signature)?;
	let randomness: [u8; 32] = decode("randomness", &response.randomness)?;

	if !signature_verifies(chain, response.round, &signature, &previous) {
		return Err(Error::Signature);
	}
	if <[u8; 32]>::from(Sha256::digest(signature)) != randomness {
		return Err(Error::Randomness);
	}

	let scheduled = (response.round - 1)
		.checked_mul(chain.period)
		.and_then(|t| t.checked_add(chain.genesis))
		.ok_or_else(|| Error::Malformed(format!("round {} is out of range", response.round)))?;
	if scheduled > now {
		let ahead_secs = scheduled - now;
		if ahead_secs > MAX_AHEAD_SECS {
			return Err(Error::Ahead { round: response.round, ahead_secs });
		}
	} else {
		let age_secs = now - scheduled;
		if age_secs > MAX_AGE_SECS {
			return Err(Error::Stale { round: response.round, age_secs });
		}
	}
	Ok(Beacon { round: response.round, randomness })
}

/// `e(g1, signature) = e(public key, H(SHA-256(previous ‖ round)))`, with the
/// round as 8 bytes big-endian.
fn signature_verifies(
	chain: &Chain,
	round: u64,
	signature: &[u8; 96],
	previous: &[u8; 96],
) -> bool {
	// `from_compressed` refuses points off the curve or outside the subgroup.
	let (Some(public_key), Some(signature)) = (
		Option::<G1Affine>::from(G1Affine::from_compressed(&chain.public_key)),
		Option::<G2Affine>::from(G2Affine::from_compressed(signature)),
	) else {
		return false;
	};
	let message = Sha256::new()
		.chain_update(previous)
		.chain_update(round.to_be_bytes())
		.finalize();
	let point =
		<G2Projective as HashToCurve<ExpandMsgXmd<Sha256>>>::hash_to_curve([&message[..]], DST);
	pairing(&G1Affine::generator(), &signature) == pairing(&public_key, &G2Affine::from(point))
}

fn decode<const N: usize>(name: &str, text: &str) -> Result<[u8; N], Error> {
	let mut out = [0u8; N];
	hex::decode_to_slice(text, &mut out)
		.map_err(|e| Error::Malformed(format!("{name}: {e} (expected {N} bytes of hex)")))?;
	Ok(out)
}

/// Lowercase hex to bytes at compile time, for the pinned key.
const fn hex_48(text: &[u8; 96]) -> [u8; 48] {
	const fn nibble(c: u8) -> u8 {
		match c {
			b'0'..=b'9' => c - b'0',
			b'a'..=b'f' => c - b'a' + 10,
			_ => panic!("not lowercase hex"),
		}
	}
	let mut out = [0u8; 48];
	let mut i = 0;
	while i < 48 {
		out[i] = nibble(text[2 * i]) << 4 | nibble(text[2 * i + 1]);
		i += 1;
	}
	out
}
