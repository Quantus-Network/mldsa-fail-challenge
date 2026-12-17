//! The host of a run. Runs the submission's reducer under the timed harness
//! in a process of its own, `bench-worker`, the only binary that links
//! contestant code; the workflow runs that one sandboxed and trusts nothing
//! it does beyond answering the host's requests (`runner::worker`). The
//! host streams every counted basis to the trusted sink, which decides what
//! arrived in time, re-scored by `runner verify`. Contestant code never
//! shares a process with that stream.
//!
//! ```text
//! bench --seed HEX --secs S --basis OUT|- [--n N --m M] [--worker PATH]
//!       [--snapshot-secs 30] [--report FILE] [--events FILE] [--trace]
//!       [--skip-final-verify]
//! ```
//!
//! `--worker` is the worker to start, by default `bench-worker` beside this
//! binary. With `--basis -`, every counted basis is written to standard
//! output as a frame of the snapshot stream (`runner::stream`), starting
//! with the instance's starting basis; the sink on the other end decides
//! which one arrived in time. With a path, the file always holds a complete
//! basis: the starting basis before the reducer runs, then the newest
//! counted basis (atomically replaced every `--snapshot-secs` and once more
//! at the end). The clock starts when the process does, before the worker
//! is started. Exits non-zero unless the final scored basis was delivered.
//!
//! After the budget the host verifies the final basis in-process and exits 1
//! if it was rejected. `--skip-final-verify` leaves that to the trusted
//! verifier: the report's `result` is then `null` and the exit code says
//! only that the run ended and the final basis was delivered.

use std::{
	fs::{self, File},
	io::{self, BufWriter, Write},
	path::{Path, PathBuf},
	process::{Child, Command, ExitCode, Stdio},
	time::{Duration, Instant},
};

use qp_rusty_crystals_lattice_attack::{
	harness::{run, Budget, JsonlObserver, Observer, Report, StderrObserver},
	Basis, Instance, Reducer,
};
use runner::{
	stream::{write_header, write_snapshot},
	worker::RemoteReducer,
	write_json, Flags,
};

const USAGE: &str = "usage:
  bench --seed HEX --secs S --basis OUT|- [--n N --m M] [--worker PATH]
        [--snapshot-secs 30] [--report FILE] [--events FILE] [--trace]
        [--skip-final-verify]";

fn main() -> ExitCode {
	let started = Instant::now();
	match Flags::parse(std::env::args().skip(1), USAGE).and_then(|flags| bench(&flags, started)) {
		Ok(code) => code,
		Err(message) => {
			eprintln!("{message}");
			ExitCode::from(2)
		},
	}
}

/// Runs the worker under the harness. The worker is ended once the run is
/// over; one started through a wrapper this process cannot signal is left to
/// whoever confines it.
fn bench(flags: &Flags, started: Instant) -> Result<ExitCode, String> {
	let worker = match flags.get("worker") {
		Some(path) => PathBuf::from(path),
		None => std::env::current_exe()
			.map_err(|e| format!("cannot locate bench-worker: {e}"))?
			.with_file_name("bench-worker"),
	};
	let mut child = None::<Child>;
	let result = bench_with(flags, started, |start| {
		let mut spawned = Command::new(&worker)
			.stdin(Stdio::piped())
			.stdout(Stdio::piped())
			.spawn()
			.map_err(|e| format!("{}: {e}", worker.display()))?;
		let (requests, responses) = (spawned.stdin.take().unwrap(), spawned.stdout.take().unwrap());
		child = Some(spawned);
		RemoteReducer::connect(requests, responses, start).map_err(|e| format!("worker: {e}"))
	});
	if let Some(mut child) = child {
		if child.kill().is_ok() {
			let _ = child.wait();
		}
	}
	let report = result?;
	Ok(ExitCode::from(exit_code(&report)))
}

/// 1 if the host verified the final basis and rejected it, else 0.
fn exit_code(report: &Report) -> u8 {
	match report.result {
		Some(Err(_)) => 1,
		Some(Ok(_)) | None => 0,
	}
}

/// Runs the reducer `make` builds from the starting basis under a budget
/// that began at `started`, delivering snapshots as `--basis` asks. The
/// snapshot writer is opened before `make` runs, so a stream's header is on
/// the wire before any worker has been started.
fn bench_with<R: Reducer + 'static>(
	flags: &Flags,
	started: Instant,
	make: impl FnOnce(&Basis) -> Result<R, String>,
) -> Result<Report, String> {
	let secs: f64 = flags.number("secs")?.ok_or("--secs is required")?;
	let mut budget =
		Budget::new(Duration::try_from_secs_f64(secs).map_err(|e| format!("--secs: {e}"))?);
	budget.start = Some(started);
	budget.trace = flags.get("trace").is_some();
	budget.include_basis = false;
	budget.verify_final = flags.get("skip-final-verify").is_none();

	let mut snapshots = match flags.required("basis")? {
		"-" => SnapshotWriter::stream(BufWriter::with_capacity(1 << 20, io::stdout().lock()))
			.map_err(|e| format!("stdout: {e}"))?,
		path => SnapshotWriter::file(
			PathBuf::from(path),
			Duration::from_secs_f64(flags.number("snapshot-secs")?.unwrap_or(30.0)),
		),
	};
	let instance: Instance = flags.instance()?;
	let reducer = make(&instance.start_basis())?;

	let mut progress = StderrObserver;
	let mut events = flags
		.get("events")
		.map(|path| File::create(path).map(|f| JsonlObserver::new(BufWriter::new(f))))
		.transpose()
		.map_err(|e| format!("--events: {e}"))?;
	let mut observers: Vec<&mut dyn Observer> = vec![&mut snapshots, &mut progress];
	if let Some(events) = &mut events {
		observers.push(events);
	}

	let report = run(&instance, reducer, &budget, &mut observers);

	if let Some(events) = events {
		events.finish().map_err(|e| format!("--events: {e}"))?;
	}
	if let Some(path) = flags.get("report") {
		write_json(Path::new(path), &report)?;
	}
	snapshots.status.map_err(|e| format!("{}: {e}", snapshots.target))?;
	Ok(report)
}

/// Delivers every basis the harness hands over. To a file: the newest
/// basis, throttled to `min_interval` except for the first and final
/// deliveries, through a temporary file and a rename so the path always
/// holds a complete basis. To a stream: every delivery, unthrottled, as a
/// frame; the trusted sink at the other end keeps the newest one that
/// arrived in time. `status` is the outcome of the most recent attempt,
/// which after a run is the final scored basis.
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
			Target::Stream(_) => write!(f, "snapshot stream"),
		}
	}
}

impl SnapshotWriter {
	fn file(path: PathBuf, min_interval: Duration) -> Self {
		SnapshotWriter {
			target: Target::File { path, min_interval, last_write: None },
			status: Err(io::Error::other("no basis written")),
		}
	}

	/// Writes the stream header at once, before any snapshot exists.
	fn stream(mut out: impl Write + 'static) -> io::Result<Self> {
		write_header(&mut out)?;
		out.flush()?;
		Ok(SnapshotWriter {
			target: Target::Stream(Box::new(out)),
			status: Err(io::Error::other("no basis written")),
		})
	}

	fn write_file(path: &Path, basis: &Basis) -> io::Result<()> {
		let tmp = path.with_extension("tmp");
		let mut w = BufWriter::new(File::create(&tmp)?);
		basis.write_binary(&mut w)?;
		w.flush()?;
		w.into_inner()?.sync_all()?;
		fs::rename(&tmp, path)
	}
}

impl Observer for SnapshotWriter {
	fn on_snapshot(&mut self, steps_applied: u64, basis: &Basis, last: bool) {
		match &mut self.target {
			Target::File { path, min_interval, last_write } => {
				if !last && last_write.is_some_and(|t| t.elapsed() < *min_interval) {
					return;
				}
				self.status = Self::write_file(path, basis);
				if self.status.is_ok() {
					*last_write = Some(Instant::now());
				}
			},
			Target::Stream(out) => {
				self.status = write_snapshot(out, basis).and_then(|()| out.flush());
			},
		}
		if let Err(e) = &self.status {
			eprintln!("[snapshot] after {steps_applied} steps: cannot write {}: {e}", self.target);
		}
	}
}

#[cfg(test)]
mod tests {
	use std::{
		sync::{Arc, Mutex},
		thread,
	};

	use qp_rusty_crystals_lattice_attack::{Reducer, Rejection, Step, StepContext, Termination};
	use runner::stream::{max_frame_len, read_header, read_snapshot};

	use super::*;

	#[derive(Clone, Default)]
	struct SharedBuf(Arc<Mutex<Vec<u8>>>);

	impl Write for SharedBuf {
		fn write(&mut self, data: &[u8]) -> io::Result<usize> {
			self.0.lock().unwrap().extend_from_slice(data);
			Ok(data.len())
		}
		fn flush(&mut self) -> io::Result<()> {
			Ok(())
		}
	}

	fn basis(x: i64) -> Basis {
		Basis::new(vec![vec![x, 0], vec![1, x + 1]])
	}

	fn binary(b: &Basis) -> Vec<u8> {
		let mut out = Vec::new();
		b.write_binary(&mut out).unwrap();
		out
	}

	#[test]
	fn stream_writer_sends_the_header_then_every_snapshot_unthrottled() {
		let buf = SharedBuf::default();
		let mut writer = SnapshotWriter::stream(buf.clone()).unwrap();
		writer.on_snapshot(0, &basis(1), false);
		writer.on_snapshot(1, &basis(2), false);
		writer.on_snapshot(1, &basis(2), true);
		writer.status.unwrap();

		let wire = buf.0.lock().unwrap().clone();
		let mut r = wire.as_slice();
		read_header(&mut r).unwrap();
		let max = max_frame_len(2);
		assert_eq!(read_snapshot(&mut r, max).unwrap(), Some(binary(&basis(1))));
		assert_eq!(read_snapshot(&mut r, max).unwrap(), Some(binary(&basis(2))));
		assert_eq!(read_snapshot(&mut r, max).unwrap(), Some(binary(&basis(2))));
		assert_eq!(read_snapshot(&mut r, max).unwrap(), None);
	}

	/// Swaps the first two rows, briefly, until asked to stop.
	struct Swapper;

	impl Reducer for Swapper {
		fn name(&self) -> String {
			"swapper".into()
		}
		fn step(&mut self, basis: &mut Basis, ctx: &StepContext) -> Step {
			basis.rows.swap(0, 1);
			if !ctx.should_stop() {
				thread::sleep(Duration::from_millis(5));
			}
			Step::Continue
		}
	}

	#[test]
	fn the_clock_starts_before_the_reducer_is_constructed() {
		let out = std::env::temp_dir().join(format!("bench-clock-{}.bin", std::process::id()));
		let args = [
			"--seed",
			&"ab".repeat(32),
			"--secs",
			"1.2",
			"--n",
			"8",
			"--m",
			"6",
			"--basis",
			out.to_str().unwrap(),
		];
		let flags = Flags::parse(args.iter().map(|s| s.to_string()), USAGE).unwrap();
		let started = Instant::now();
		let report = bench_with(&flags, started, |_| {
			thread::sleep(Duration::from_secs(1));
			Ok(Swapper)
		})
		.unwrap();
		let took = started.elapsed();
		assert_eq!(report.termination, Termination::Deadline);
		// The 1 s sleep counts against the 1.2 s budget, so the harness clock
		// reaches the deadline. Writing the basis can take a few hundred
		// milliseconds after that; a clock started after construction would
		// add the sleep again and run past 2 s.
		assert!(report.elapsed_secs >= 1.0, "{}", report.elapsed_secs);
		assert!(took < Duration::from_secs(2), "{took:?}");
		assert!(out.is_file());
		fs::remove_file(out).unwrap();
	}

	/// Runs `bench_with` on a small instance for 0.1 s with `extra` flags,
	/// writing the basis (and anything else `extra` names) under `tag`.
	fn run_small(tag: &str, extra: &[&str]) -> Report {
		let out = std::env::temp_dir().join(format!("bench-{tag}-{}.bin", std::process::id()));
		let mut args = vec![
			"--seed".to_string(),
			"ab".repeat(32),
			"--secs".into(),
			"0.1".into(),
			"--n".into(),
			"8".into(),
			"--m".into(),
			"6".into(),
			"--basis".into(),
			out.to_str().unwrap().into(),
		];
		args.extend(extra.iter().map(|s| s.to_string()));
		let flags = Flags::parse(args.into_iter(), USAGE).unwrap();
		let report = bench_with(&flags, Instant::now(), |_| Ok(Swapper)).unwrap();
		fs::remove_file(out).unwrap();
		report
	}

	#[test]
	fn skip_final_verify_flag_leaves_result_empty() {
		let report = run_small("skip", &["--skip-final-verify"]);
		assert_eq!(report.result, None);
		assert_eq!(report.termination, Termination::Deadline);
	}

	#[test]
	fn final_basis_is_verified_by_default() {
		let report = run_small("verify", &[]);
		assert!(matches!(report.result, Some(Ok(_))), "{:?}", report.result);
	}

	#[test]
	fn report_json_has_null_result_and_the_fields_publish_reads() {
		let path = std::env::temp_dir().join(format!("bench-report-{}.json", std::process::id()));
		run_small("report", &["--skip-final-verify", "--report", path.to_str().unwrap()]);
		let json: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
		fs::remove_file(path).unwrap();
		assert_eq!(json["result"], serde_json::Value::Null);
		assert_eq!(json["termination"], "Deadline");
		assert!(json["counted_steps"].as_u64().is_some(), "{json}");
		assert!(json["elapsed_secs"].as_f64().is_some(), "{json}");
	}

	#[test]
	fn exit_code_follows_the_result() {
		let mut report = run_small("exit", &[]);
		assert_eq!(exit_code(&report), 0, "{:?}", report.result);
		report.result = None;
		assert_eq!(exit_code(&report), 0);
		report.result = Some(Err(Rejection::NotInLattice { row: 0 }));
		assert_eq!(exit_code(&report), 1);
	}
}
