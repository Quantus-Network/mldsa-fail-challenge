//! Runs the submission under the timed harness. This is the one binary that
//! links contestant code, so the workflow runs it sandboxed and trusts
//! nothing it prints: only the snapshots it streams to the trusted sink
//! before the sink's deadline, re-scored by `runner verify`.
//!
//! ```text
//! bench --seed HEX --secs S --basis OUT|- [--n N --m M] [--snapshot-secs 30]
//!       [--report FILE] [--events FILE] [--trace]
//! ```
//!
//! With `--basis -`, every counted basis is written to standard output as a
//! frame of the snapshot stream (`runner::stream`), starting with the
//! instance's starting basis; the sink on the other end decides which one
//! arrived in time. With a path, the file always holds a complete basis: the
//! starting basis before the reducer runs, then the newest counted basis
//! (atomically replaced every `--snapshot-secs` and once more at the end).
//! The clock starts when the process does, before the reducer is
//! constructed. Exits non-zero unless the final scored basis was delivered.

use std::{
	fs::{self, File},
	io::{self, BufWriter, Write},
	path::{Path, PathBuf},
	process::ExitCode,
	time::{Duration, Instant},
};

use qp_rusty_crystals_lattice_attack::{
	harness::{run, Budget, JsonlObserver, Observer, Report, StderrObserver},
	Basis, Reducer,
};
use runner::{
	stream::{write_header, write_snapshot},
	write_json, Flags,
};

const USAGE: &str = "usage:
  bench --seed HEX --secs S --basis OUT|- [--n N --m M] [--snapshot-secs 30]
        [--report FILE] [--events FILE] [--trace]";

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

fn bench(flags: &Flags, started: Instant) -> Result<ExitCode, String> {
	let report = bench_with(flags, started, reducer)?;
	Ok(if report.result.is_ok() { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

/// Runs the reducer `make` builds under a budget that began at `started`,
/// delivering snapshots as `--basis` asks. The snapshot writer is opened
/// before `make` runs, so a stream's header is on the wire before any
/// contestant code has executed.
fn bench_with<R: Reducer + 'static>(
	flags: &Flags,
	started: Instant,
	make: impl FnOnce() -> Result<R, String>,
) -> Result<Report, String> {
	let secs: f64 = flags.number("secs")?.ok_or("--secs is required")?;
	let mut budget =
		Budget::new(Duration::try_from_secs_f64(secs).map_err(|e| format!("--secs: {e}"))?);
	budget.start = Some(started);
	budget.trace = flags.get("trace").is_some();
	budget.include_basis = false;

	let mut snapshots = match flags.required("basis")? {
		"-" => SnapshotWriter::stream(BufWriter::with_capacity(1 << 20, io::stdout().lock()))
			.map_err(|e| format!("stdout: {e}"))?,
		path => SnapshotWriter::file(
			PathBuf::from(path),
			Duration::from_secs_f64(flags.number("snapshot-secs")?.unwrap_or(30.0)),
		),
	};
	let reducer = make()?;
	let instance = flags.instance()?;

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

/// The contestant's reducer. Only the sandboxed build in benchmark.yml enables
/// the `submission` feature; any other build of `bench` refuses to run.
#[cfg(feature = "submission")]
fn reducer() -> Result<impl qp_rusty_crystals_lattice_attack::Reducer, String> {
	Ok(submission::reducer())
}

#[cfg(not(feature = "submission"))]
fn reducer() -> Result<no_submission::NoSubmission, String> {
	Err("bench was built without the `submission` feature, so it has no reducer to run".into())
}

#[cfg(not(feature = "submission"))]
mod no_submission {
	use qp_rusty_crystals_lattice_attack::{Basis, Reducer, Step, StepContext};

	/// Uninhabited: stands in for the reducer type so that `bench` still
	/// compiles, and is linted, without linking the submission.
	pub enum NoSubmission {}

	impl Reducer for NoSubmission {
		fn name(&self) -> String {
			match *self {}
		}

		fn step(&mut self, _: &mut Basis, _: &StepContext) -> Step {
			match *self {}
		}
	}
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

	use qp_rusty_crystals_lattice_attack::{Reducer, Step, StepContext, Termination};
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
		let report = bench_with(&flags, started, || {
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
}
