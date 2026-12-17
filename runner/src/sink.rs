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
//!
//! The stream is contestant-controlled, so the sink never holds more of it
//! than it is working on: one frame being read, one being checked and the
//! newest accepted one. A writer faster than that waits on the pipe, and
//! one that never ends the stream is abandoned [`DRAIN_WITHIN`] after
//! collection stops.

use std::{
	io::{self, Read},
	sync::mpsc::{self, RecvTimeoutError},
	thread,
	time::{Duration, Instant},
};

use qp_rusty_crystals_lattice_attack::{forgery::Candidate, Basis};

use crate::stream::{max_frame_len, read_header, read_snapshot};

/// How long after launch the header may arrive before the clock starts
/// without it. Covers process start-up, not computation.
pub const START_WITHIN: Duration = Duration::from_secs(10);

/// How long after collection the sink keeps reading, so that a writer
/// finishing its last frame sees a drained pipe rather than a broken one. A
/// writer still going after that is abandoned: the sink's own finish is
/// bounded whatever the stream does.
pub const DRAIN_WITHIN: Duration = Duration::from_secs(30);

/// Checks that a frame body is a well-formed artifact of the expected shape,
/// without trusting anything the sandbox reported about it. Returns a reason on
/// rejection.
pub type Validator = Box<dyn Fn(&[u8]) -> Result<(), String> + Send>;

pub struct Options {
	pub budget: Duration,
	pub start_within: Duration,
	/// Largest frame body accepted, refused before any of it is read.
	pub max_len: usize,
	/// Accepts only well-formed frames of the expected shape.
	pub validate: Validator,
}

impl Options {
	/// A sink that accepts a `dim × dim` basis, as the key-recovery track
	/// scores it.
	pub fn for_basis(budget: Duration, start_within: Duration, dim: usize) -> Self {
		Options {
			budget,
			start_within,
			max_len: max_frame_len(dim),
			validate: Box::new(move |bytes| {
				Basis::read_binary(bytes, dim).map(|_| ()).map_err(|e| e.to_string())
			}),
		}
	}

	/// A sink that accepts a candidate `z` of `len` coefficients, as the
	/// forgery track scores it.
	pub fn for_candidate(budget: Duration, start_within: Duration, len: usize) -> Self {
		Options {
			budget,
			start_within,
			max_len: Candidate::max_binary_len(len),
			validate: Box::new(move |bytes| {
				Candidate::read_binary(bytes, len).map(|_| ()).map_err(|e| e.to_string())
			}),
		}
	}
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
		match (self.options.validate)(bytes.as_slice()) {
			Ok(()) => {
				self.basis = Some(bytes);
				self.snapshots += 1;
				self.last_accepted = Some(at);
				Verdict::Accepted
			},
			Err(e) => {
				self.rejected += 1;
				Verdict::Invalid(e)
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
	Header,
	Snapshot(Vec<u8>),
	Eof,
	Protocol(String),
}

/// What is left of a stream once collection has stopped. The reader keeps
/// consuming it, holding none of it, so the writer is never left blocked on
/// a full pipe; [`Self::finish`] waits for the stream to end, for a while.
pub struct Drain {
	/// Disconnects when the reader thread ends.
	reader_done: mpsc::Receiver<()>,
}

impl Drain {
	/// Whether the stream ended within `within`. If not, the reader is left
	/// behind, blocked on a stream nobody else holds, and ends with the
	/// process.
	pub fn finish(self, within: Duration) -> bool {
		matches!(self.reader_done.recv_timeout(within), Err(RecvTimeoutError::Disconnected))
	}
}

/// Records the instant each read returned, so that a frame can be stamped
/// with the arrival of its last byte rather than with a later look at the
/// clock.
struct Stamped<R> {
	inner: R,
	last_read: Instant,
}

impl<R: Read> Read for Stamped<R> {
	fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
		let read = self.inner.read(buf);
		self.last_read = Instant::now();
		read
	}
}

/// Reads `input` until the deadline, the end of the stream or a framing
/// error, whichever comes first. The input is read on its own thread, which
/// stamps each event with the instant its last byte arrived.
///
/// The reader hands each event to the collector and reads no further until
/// it has been taken, so nothing queues up behind a collector that is busy
/// checking a basis. When the deadline passes, at most the one frame the
/// reader was already holding is still considered; the first event stamped
/// after the deadline ends collection.
pub fn collect(
	input: impl Read + Send + 'static,
	launched: Instant,
	options: Options,
) -> (Outcome, Drain) {
	let (tx, rx) = mpsc::sync_channel(0);
	let (reader_alive, reader_done) = mpsc::channel();
	let max_len = options.max_len;
	thread::spawn(move || {
		let _reader_alive = reader_alive;
		let mut input = Stamped { inner: input, last_read: Instant::now() };
		// A hand-off may wait for the collector, and fails once collection
		// has stopped; the stamp is the read's, not the hand-off's.
		let hand_over = |at, event| tx.send((at, event)).is_ok();
		let mut more = match read_header(&mut input) {
			Ok(true) => hand_over(input.last_read, Event::Header),
			Ok(false) => {
				hand_over(input.last_read, Event::Eof);
				false
			},
			Err(e) => {
				hand_over(input.last_read, Event::Protocol(format!("header: {e}")));
				false
			},
		};
		while more {
			more = match read_snapshot(&mut input, max_len) {
				Ok(Some(bytes)) => hand_over(input.last_read, Event::Snapshot(bytes)),
				Ok(None) => {
					hand_over(input.last_read, Event::Eof);
					false
				},
				Err(e) => {
					hand_over(input.last_read, Event::Protocol(e.to_string()));
					false
				},
			};
		}
		// Nothing more is read as a frame; the rest is discarded as it
		// comes, so that the writer sees a drained pipe, not a stalled one.
		let _ = io::copy(&mut input, &mut io::sink());
	});

	let mut sink = Sink::new(launched, options);
	let ended = loop {
		let wait = sink.deadline().saturating_duration_since(Instant::now());
		let (at, event) = match rx.recv_timeout(wait) {
			Ok(stamped) => stamped,
			Err(RecvTimeoutError::Timeout) => break Ended::Deadline,
			Err(RecvTimeoutError::Disconnected) =>
				break Ended::Protocol("the reader stopped without ending the stream".into()),
		};
		match event {
			Event::Header => sink.header(at),
			Event::Snapshot(bytes) =>
				if sink.snapshot(at, bytes) == Verdict::Late {
					break Ended::Deadline;
				},
			_ if at > sink.deadline() => break Ended::Deadline,
			Event::Eof => break Ended::Eof,
			Event::Protocol(e) => break Ended::Protocol(e),
		}
	};
	// From here the reader's hand-offs fail and it only discards.
	drop(rx);
	(sink.outcome(ended), Drain { reader_done })
}
