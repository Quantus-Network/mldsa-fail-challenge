//! The host of a forgery run. Runs the submission's forger under the timed
//! driver in a process of its own, `forge-worker`, the only binary that links
//! contestant code; the workflow runs that one sandboxed and trusts nothing it
//! does beyond answering the host's requests (`runner::forge_worker`). The host
//! streams every counted candidate to the trusted sink, which decides what
//! arrived in time, re-judged by `runner forge-verify`. Contestant code never
//! shares a process with that stream.
//!
//! ```text
//! forge --secs S --z OUT|- --public-key FILE
//!       [--submission HEX] [--randomness FILE]
//!       [--worker PATH] [--snapshot-secs 30] [--report FILE]
//! ```
//!
//! `--worker` is the worker to start, by default `forge-worker` beside this
//! binary. The public key is derived here from the submission and 32 bytes of
//! randomness, written to `--public-key`, and passed to the worker; the seed
//! and the signing key are not. With `--z -`, every counted candidate is
//! written to standard output as a frame of the snapshot stream
//! (`runner::stream`), starting with the all-zero candidate; the sink on the
//! other end decides which one arrived in time. With a path, the file always
//! holds a complete candidate: the newest counted one, replaced atomically.
//! The clock starts when the process does, before the worker is started, and
//! bounds the worker's introduction as well as every step. Exits non-zero if
//! the forger's process failed or wedged past the deadline, during its
//! construction included.

use std::{
	fs::{self, File},
	io::{self, BufWriter, Read, Write},
	path::{Path, PathBuf},
	process::{Command, ExitCode, Stdio},
	time::{Duration, Instant},
};

use qp_rusty_crystals_lattice_attack::{
	drive_forger,
	forgery::{Candidate, ForgeryInstance, Z_LEN},
	harness::{Budget, Termination},
};
use runner::{
	forge_worker::RemoteForger,
	stream::{write_frame, write_header},
	Flags,
};

const USAGE: &str = "usage:
  forge --secs S --z OUT|- --public-key FILE
        [--submission HEX] [--randomness FILE]
        [--worker PATH] [--snapshot-secs 30] [--report FILE]";

fn main() -> ExitCode {
	let started = Instant::now();
	match Flags::parse(std::env::args().skip(1), USAGE).and_then(|flags| forge(&flags, started)) {
		Ok(code) => code,
		Err(message) => {
			eprintln!("{message}");
			ExitCode::from(2)
		},
	}
}

/// Runs the worker under the driver. The worker is ended once the run is over.
fn forge(flags: &Flags, started: Instant) -> Result<ExitCode, String> {
	let worker = match flags.get("worker") {
		Some(path) => PathBuf::from(path),
		None => std::env::current_exe()
			.map_err(|e| format!("cannot locate forge-worker: {e}"))?
			.with_file_name("forge-worker"),
	};

	let secs: f64 = flags.number("secs")?.ok_or("--secs is required")?;
	let mut budget =
		Budget::new(Duration::try_from_secs_f64(secs).map_err(|e| format!("--secs: {e}"))?);
	budget.start = Some(started);

	let mut snapshots = match flags.required("z")? {
		"-" => SnapshotWriter::stream(BufWriter::with_capacity(1 << 20, io::stdout().lock()))
			.map_err(|e| format!("stdout: {e}"))?,
		path => SnapshotWriter::file(
			PathBuf::from(path),
			Duration::from_secs_f64(flags.number("snapshot-secs")?.unwrap_or(30.0)),
		),
	};

	let submission = match flags.get("submission") {
		Some(hex) => decode_hex(hex)?,
		None => b"mldsa.fail/forgery-track/local".to_vec(),
	};
	let mut randomness = [0u8; 32];
	match flags.get("randomness") {
		Some(path) => {
			let bytes = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
			randomness =
				bytes.as_slice().try_into().map_err(|_| format!("{path}: expected 32 bytes"))?;
		},
		None => File::open("/dev/urandom")
			.and_then(|mut f| f.read_exact(&mut randomness))
			.map_err(|e| format!("/dev/urandom: {e}"))?,
	};
	let instance = ForgeryInstance::derive(&submission, &randomness);
	randomness.fill(0);
	let public_key_path = flags.required("public-key")?;
	fs::write(public_key_path, instance.public_key())
		.map_err(|e| format!("{public_key_path}: {e}"))?;

	let mut spawned = Command::new(&worker)
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.spawn()
		.map_err(|e| format!("{}: {e}", worker.display()))?;
	let (requests, responses) = (spawned.stdin.take().unwrap(), spawned.stdout.take().unwrap());
	let mut child = Some(spawned);
	let connected = RemoteForger::connect(
		requests,
		responses,
		Z_LEN,
		instance.public_key(),
		started + budget.wall,
	)
	.map_err(|e| format!("worker: {e}"));

	let outcome = connected.map(|forger| {
		let (final_candidate, termination) =
			drive_forger(forger, &budget, |steps, candidate| snapshots.deliver(steps, candidate));
		snapshots.finalize(&final_candidate);
		termination
	});

	if let Some(mut child) = child.take() {
		if child.kill().is_ok() {
			let _ = child.wait();
		}
	}
	let termination = outcome?;
	snapshots.status.map_err(|e| format!("{}: {e}", snapshots.target))?;
	if let Some(path) = flags.get("report") {
		let elapsed_secs = started.elapsed().as_secs_f64();
		fs::write(
			path,
			format!("{{\"termination\":\"{termination:?}\",\"elapsed_secs\":{elapsed_secs}}}\n"),
		)
		.map_err(|e| format!("{path}: {e}"))?;
	}
	eprintln!("forge: finished ({termination:?})");
	Ok(if matches!(termination, Termination::ReducerPanicked | Termination::Watchdog) {
		ExitCode::from(1)
	} else {
		ExitCode::SUCCESS
	})
}

/// Delivers every candidate the driver hands over. To a file: the newest one,
/// throttled to `min_interval` except for the first and final deliveries,
/// through a temporary file and a rename so the path always holds a complete
/// candidate. To a stream: every delivery, unthrottled, as a frame; the trusted
/// sink at the other end keeps the newest one that arrived in time. `status` is
/// the outcome of the most recent attempt.
struct SnapshotWriter {
	target: Target,
	status: io::Result<()>,
}

enum Target {
	File { path: PathBuf, min_interval: Duration, last_write: Option<Instant> },
	Stream(Box<dyn Write>),
}

impl std::fmt::Display for Target {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Target::File { path, .. } => write!(f, "{}", path.display()),
			Target::Stream(_) => write!(f, "candidate stream"),
		}
	}
}

impl SnapshotWriter {
	fn file(path: PathBuf, min_interval: Duration) -> Self {
		SnapshotWriter {
			target: Target::File { path, min_interval, last_write: None },
			status: Err(io::Error::other("no candidate written")),
		}
	}

	/// Writes the stream header at once, before any candidate exists.
	fn stream(mut out: impl Write + 'static) -> io::Result<Self> {
		write_header(&mut out)?;
		out.flush()?;
		Ok(SnapshotWriter {
			target: Target::Stream(Box::new(out)),
			status: Err(io::Error::other("no candidate written")),
		})
	}

	fn deliver(&mut self, steps: u64, candidate: &Candidate) {
		match &mut self.target {
			Target::File { path, min_interval, last_write } => {
				if last_write.is_some_and(|t| t.elapsed() < *min_interval) {
					return;
				}
				self.status = write_file(path, candidate);
				if self.status.is_ok() {
					*last_write = Some(Instant::now());
				}
			},
			Target::Stream(out) => {
				self.status = write_candidate_frame(out, candidate).and_then(|()| out.flush());
			},
		}
		if let Err(e) = &self.status {
			eprintln!("[snapshot] after {steps} steps: cannot write {}: {e}", self.target);
		}
	}

	/// Always writes the run's final candidate, so a file target holds the
	/// last counted `z` even if throttling skipped it. A stream has already
	/// carried it as its last frame.
	fn finalize(&mut self, candidate: &Candidate) {
		if let Target::File { path, last_write, .. } = &mut self.target {
			self.status = write_file(path, candidate);
			if self.status.is_ok() {
				*last_write = Some(Instant::now());
			}
		}
	}
}

fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
	let text = text.trim().trim_start_matches("0x");
	if !text.len().is_multiple_of(2) {
		return Err("--submission: odd length".into());
	}
	(0..text.len())
		.step_by(2)
		.map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|e| format!("--submission: {e}")))
		.collect()
}

fn write_candidate_frame(w: &mut impl Write, candidate: &Candidate) -> io::Result<()> {
	let mut body = Vec::new();
	candidate.write_binary(&mut body)?;
	write_frame(w, &body)
}

fn write_file(path: &Path, candidate: &Candidate) -> io::Result<()> {
	let tmp = path.with_extension("tmp");
	let mut w = BufWriter::new(File::create(&tmp)?);
	candidate.write_binary(&mut w)?;
	w.flush()?;
	w.into_inner()?.sync_all()?;
	fs::rename(&tmp, path)
}
