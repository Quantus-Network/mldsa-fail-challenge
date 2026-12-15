//! The trusted end of the snapshot stream: the only writer of the scored
//! basis.
//!
//! `bench` runs as the sandbox user and streams every snapshot the harness
//! produces (see [`crate::stream`]). The sink runs as the trusted user with
//! its own clock: the budget starts when the stream's header arrives, or
//! [`Options::start_within`] after launch at the latest, so a late header buys
//! nothing. A snapshot counts if its last byte arrived by the deadline and it
//! parses as a basis of the right dimension; the newest counted snapshot is
//! what gets scored. Whatever the sandbox does after the deadline cannot
//! reach the scored file, because the sink stops looking.

use std::{
	io::{self, Read},
	sync::mpsc::{self, Receiver, RecvTimeoutError},
	thread::{self, JoinHandle},
	time::{Duration, Instant},
};

use qp_rusty_crystals_lattice_attack::Basis;

use crate::stream::{max_frame_len, read_header, read_snapshot};

/// How long after launch the header may arrive before the clock starts
/// without it. Covers process start-up, not computation.
pub const START_WITHIN: Duration = Duration::from_secs(10);

#[derive(Clone, Debug)]
pub struct Options {
	pub budget: Duration,
	/// Dimension every accepted basis must have.
	pub dim: usize,
	pub start_within: Duration,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
	Accepted,
	/// Arrived after the deadline.
	Late,
	/// Not a basis of the expected dimension.
	Invalid(String),
}

/// Why collection stopped.
#[derive(Debug, PartialEq, Eq)]
pub enum Ended {
	/// The writer closed the stream before the deadline.
	Eof,
	Deadline,
	/// The stream broke the framing; nothing after that point is read as a
	/// snapshot.
	Protocol(String),
}

impl Ended {
	pub fn label(&self) -> &'static str {
		match self {
			Ended::Eof => "eof",
			Ended::Deadline => "deadline",
			Ended::Protocol(_) => "protocol",
		}
	}
}

#[derive(Debug)]
pub struct Outcome {
	/// The newest accepted snapshot, as the bytes to score.
	pub basis: Option<Vec<u8>>,
	pub snapshots: u64,
	pub rejected: u64,
	/// Seconds from launch to the start of the clock.
	pub start_secs: f64,
	/// Seconds from the start of the clock to the newest accepted snapshot.
	pub last_snapshot_secs: Option<f64>,
	pub ended: Ended,
}

/// The acceptance rules, independent of any I/O. Instants are supplied by
/// the caller so the rules can be exercised without waiting.
pub struct Sink {
	options: Options,
	launched: Instant,
	start: Option<Instant>,
	deadline: Instant,
	basis: Option<Vec<u8>>,
	snapshots: u64,
	rejected: u64,
	last_accepted: Option<Instant>,
}

impl Sink {
	pub fn new(launched: Instant, options: Options) -> Self {
		Sink {
			deadline: launched + options.start_within + options.budget,
			options,
			launched,
			start: None,
			basis: None,
			snapshots: 0,
			rejected: 0,
			last_accepted: None,
		}
	}

	/// The header arrived at `at`: the clock starts then, or at the cap if
	/// that is earlier. Only the first call counts.
	pub fn header(&mut self, at: Instant) {
		if self.start.is_some() {
			return;
		}
		let start = at.min(self.latest_start());
		self.start = Some(start);
		self.deadline = start + self.options.budget;
	}

	pub fn deadline(&self) -> Instant {
		self.deadline
	}

	/// A frame whose last byte arrived at `at`.
	pub fn snapshot(&mut self, at: Instant, bytes: Vec<u8>) -> Verdict {
		if at > self.deadline {
			self.rejected += 1;
			return Verdict::Late;
		}
		match Basis::read_binary(bytes.as_slice(), self.options.dim) {
			Ok(_) => {
				self.basis = Some(bytes);
				self.snapshots += 1;
				self.last_accepted = Some(at);
				Verdict::Accepted
			},
			Err(e) => {
				self.rejected += 1;
				Verdict::Invalid(e.to_string())
			},
		}
	}

	pub fn outcome(self, ended: Ended) -> Outcome {
		let start = self.start.unwrap_or_else(|| self.latest_start());
		Outcome {
			basis: self.basis,
			snapshots: self.snapshots,
			rejected: self.rejected,
			start_secs: start.duration_since(self.launched).as_secs_f64(),
			last_snapshot_secs: self
				.last_accepted
				.map(|at| at.saturating_duration_since(start).as_secs_f64()),
			ended,
		}
	}

	fn latest_start(&self) -> Instant {
		self.launched + self.options.start_within
	}
}

enum Event {
	Header(Instant),
	Snapshot(Instant, Vec<u8>),
	Eof,
	Protocol(String),
}

/// What is left of a stream once collection has stopped. The reader keeps
/// consuming it so the writer is never left blocked on a full pipe;
/// [`Self::finish`] waits for the stream to end.
pub struct Drain {
	events: Receiver<Event>,
	reader: JoinHandle<()>,
}

impl Drain {
	pub fn finish(self) {
		drop(self.events);
		let _ = self.reader.join();
	}
}

/// Reads `input` until the deadline, the end of the stream or a framing
/// error, whichever comes first. The input is read on its own thread, which
/// stamps each frame with the instant its last byte arrived.
pub fn collect(
	input: impl Read + Send + 'static,
	launched: Instant,
	options: Options,
) -> (Outcome, Drain) {
	let (tx, rx) = mpsc::channel();
	let max_len = max_frame_len(options.dim);
	let reader = thread::spawn(move || {
		let mut input = input;
		// Sends fail once collection has stopped; reading continues so that
		// the writer sees a drained pipe rather than a stalled one.
		match read_header(&mut input) {
			Ok(true) => {
				let _ = tx.send(Event::Header(Instant::now()));
			},
			Ok(false) => {
				let _ = tx.send(Event::Eof);
				return;
			},
			Err(e) => {
				let _ = tx.send(Event::Protocol(format!("header: {e}")));
				let _ = io::copy(&mut input, &mut io::sink());
				return;
			},
		}
		loop {
			match read_snapshot(&mut input, max_len) {
				Ok(Some(bytes)) => {
					let _ = tx.send(Event::Snapshot(Instant::now(), bytes));
				},
				Ok(None) => {
					let _ = tx.send(Event::Eof);
					return;
				},
				Err(e) => {
					let _ = tx.send(Event::Protocol(e.to_string()));
					let _ = io::copy(&mut input, &mut io::sink());
					return;
				},
			}
		}
	});

	let mut sink = Sink::new(launched, options);
	let ended = loop {
		let wait = sink.deadline().saturating_duration_since(Instant::now());
		match rx.recv_timeout(wait) {
			Ok(Event::Header(at)) => sink.header(at),
			Ok(Event::Snapshot(at, bytes)) => {
				sink.snapshot(at, bytes);
			},
			Ok(Event::Eof) => break Ended::Eof,
			Ok(Event::Protocol(e)) => break Ended::Protocol(e),
			Err(RecvTimeoutError::Timeout) => break Ended::Deadline,
			Err(RecvTimeoutError::Disconnected) =>
				break Ended::Protocol("the reader stopped without ending the stream".into()),
		}
	};
	(sink.outcome(ended), Drain { events: rx, reader })
}
