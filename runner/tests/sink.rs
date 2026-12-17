//! The trusted snapshot sink: what it accepts, when it stops, what it keeps.

use std::{
	io::{self, Read},
	sync::mpsc::{self, Sender},
	thread,
	time::{Duration, Instant},
};

use qp_rusty_crystals_lattice_attack::Basis;
use runner::{
	sink::{collect, Ended, Options, Sink, Verdict},
	stream::{write_header, write_snapshot},
};

fn options(budget_ms: u64) -> Options {
	Options::for_basis(Duration::from_millis(budget_ms), Duration::from_millis(50), 2)
}

fn basis(x: i64) -> Basis {
	Basis::new(vec![vec![x, 0], vec![1, x + 1]])
}

fn binary(b: &Basis) -> Vec<u8> {
	let mut out = Vec::new();
	b.write_binary(&mut out).unwrap();
	out
}

fn snapshot_frame(b: &Basis) -> Vec<u8> {
	let mut out = Vec::new();
	write_snapshot(&mut out, b).unwrap();
	out
}

fn header_frame() -> Vec<u8> {
	let mut out = Vec::new();
	write_header(&mut out).unwrap();
	out
}

// --- The decision logic, driven with synthetic instants -------------------

#[test]
fn the_last_snapshot_completed_by_the_deadline_is_kept() {
	let t0 = Instant::now();
	let mut sink = Sink::new(t0, options(10_000));
	sink.header(t0);
	let budget = Duration::from_millis(10_000);
	assert_eq!(sink.deadline(), t0 + budget);

	assert_eq!(sink.snapshot(t0 + Duration::from_secs(1), binary(&basis(1))), Verdict::Accepted);
	assert_eq!(sink.snapshot(t0 + Duration::from_secs(2), binary(&basis(2))), Verdict::Accepted);
	assert_eq!(sink.snapshot(t0 + budget, binary(&basis(3))), Verdict::Accepted);
	assert_eq!(
		sink.snapshot(t0 + budget + Duration::from_millis(1), binary(&basis(4))),
		Verdict::Late
	);

	let outcome = sink.outcome(Ended::Deadline);
	assert_eq!(outcome.basis, Some(binary(&basis(3))));
	assert_eq!(outcome.snapshots, 3);
	assert_eq!(outcome.rejected, 1);
	assert_eq!(outcome.last_snapshot_secs, Some(10.0));
	assert_eq!(outcome.start_secs, 0.0);
	assert_eq!(outcome.ended, Ended::Deadline);
}

#[test]
fn a_late_header_cannot_push_the_deadline_past_the_cap() {
	let t0 = Instant::now();
	let (start_within, budget) = (Duration::from_millis(50), Duration::from_millis(10_000));
	let mut sink = Sink::new(t0, options(10_000));
	// Before any header the deadline is the capped start plus the budget.
	assert_eq!(sink.deadline(), t0 + start_within + budget);
	sink.header(t0 + Duration::from_secs(30));
	assert_eq!(sink.deadline(), t0 + start_within + budget);
	assert_eq!(sink.outcome(Ended::Eof).start_secs, 0.05);

	let mut sink = Sink::new(t0, options(10_000));
	sink.header(t0 + Duration::from_millis(20));
	assert_eq!(sink.deadline(), t0 + Duration::from_millis(20) + budget);
}

#[test]
fn a_snapshot_of_the_wrong_dimension_is_rejected_and_the_previous_kept() {
	let t0 = Instant::now();
	let mut sink = Sink::new(t0, options(10_000));
	sink.header(t0);
	assert_eq!(sink.snapshot(t0, binary(&basis(1))), Verdict::Accepted);
	let three = Basis::new(vec![vec![1, 0, 0], vec![0, 1, 0], vec![0, 0, 1]]);
	assert!(matches!(sink.snapshot(t0, binary(&three)), Verdict::Invalid(_)));
	assert!(matches!(sink.snapshot(t0, b"not a basis".to_vec()), Verdict::Invalid(_)));
	let outcome = sink.outcome(Ended::Eof);
	assert_eq!(outcome.basis, Some(binary(&basis(1))));
	assert_eq!(outcome.snapshots, 1);
	assert_eq!(outcome.rejected, 2);
}

#[test]
fn nothing_accepted_means_no_basis() {
	let t0 = Instant::now();
	let sink = Sink::new(t0, options(10));
	let outcome = sink.outcome(Ended::Eof);
	assert_eq!(outcome.basis, None);
	assert_eq!(outcome.snapshots, 0);
	assert_eq!(outcome.last_snapshot_secs, None);
}

// --- The collection loop, driven over a stream fed from another thread ----

/// A reader fed chunk by chunk; the stream ends when the sender is dropped.
struct Feed {
	rx: mpsc::Receiver<Vec<u8>>,
	pending: Vec<u8>,
}

impl Read for Feed {
	fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
		if self.pending.is_empty() {
			match self.rx.recv() {
				Ok(chunk) => self.pending = chunk,
				Err(_) => return Ok(0),
			}
		}
		let n = buf.len().min(self.pending.len());
		buf[..n].copy_from_slice(&self.pending[..n]);
		self.pending.drain(..n);
		Ok(n)
	}
}

fn feed() -> (Sender<Vec<u8>>, Feed) {
	let (tx, rx) = mpsc::channel();
	(tx, Feed { rx, pending: Vec::new() })
}

#[test]
fn collection_ends_at_the_deadline_while_a_frame_is_still_arriving() {
	let (tx, input) = feed();
	tx.send(header_frame()).unwrap();
	tx.send(snapshot_frame(&basis(1))).unwrap();
	// A frame announced but only a few bytes of it on the wire.
	let partial = snapshot_frame(&basis(2));
	tx.send(partial[..6].to_vec()).unwrap();

	let t = Instant::now();
	let (outcome, drain) = collect(input, Instant::now(), options(200));
	let took = t.elapsed();
	assert!(took >= Duration::from_millis(150) && took < Duration::from_secs(2), "{took:?}");
	assert_eq!(outcome.ended, Ended::Deadline);
	assert_eq!(outcome.basis, Some(binary(&basis(1))));
	assert_eq!(outcome.snapshots, 1);

	// The writer finishes its frame after the deadline; the sink drains it
	// rather than leaving the writer blocked, and still ends cleanly.
	tx.send(partial[6..].to_vec()).unwrap();
	tx.send(snapshot_frame(&basis(3))).unwrap();
	drop(tx);
	assert!(drain.finish(Duration::from_secs(5)));
}

#[test]
fn a_writer_that_never_ends_the_stream_cannot_hold_the_sink() {
	let (tx, input) = feed();
	tx.send(header_frame()).unwrap();
	tx.send(snapshot_frame(&basis(1))).unwrap();
	// Half a frame, then silence: the stream stays open.
	tx.send(snapshot_frame(&basis(2))[..6].to_vec()).unwrap();

	let (outcome, drain) = collect(input, Instant::now(), options(100));
	assert_eq!(outcome.ended, Ended::Deadline);
	assert_eq!(outcome.basis, Some(binary(&basis(1))));

	let t = Instant::now();
	assert!(!drain.finish(Duration::from_millis(100)));
	let took = t.elapsed();
	assert!(took >= Duration::from_millis(100) && took < Duration::from_secs(2), "{took:?}");
	drop(tx);
}

#[test]
fn collection_ends_with_the_stream_before_the_deadline() {
	let (tx, input) = feed();
	tx.send(header_frame()).unwrap();
	tx.send(snapshot_frame(&basis(1))).unwrap();
	tx.send(snapshot_frame(&basis(2))).unwrap();
	drop(tx);

	let t = Instant::now();
	let (outcome, drain) = collect(input, Instant::now(), options(10_000));
	assert!(t.elapsed() < Duration::from_secs(2));
	assert_eq!(outcome.ended, Ended::Eof);
	assert_eq!(outcome.basis, Some(binary(&basis(2))));
	assert_eq!(outcome.snapshots, 2);
	assert!(drain.finish(Duration::from_secs(5)));
}

#[test]
fn a_protocol_error_ends_collection_and_keeps_the_last_good_basis() {
	let (tx, input) = feed();
	tx.send(header_frame()).unwrap();
	tx.send(snapshot_frame(&basis(1))).unwrap();
	tx.send(u32::MAX.to_le_bytes().to_vec()).unwrap();
	let writer = thread::spawn(move || {
		// Whatever follows is never read as a frame.
		thread::sleep(Duration::from_millis(50));
		let _ = tx.send(snapshot_frame(&basis(2)));
	});

	let (outcome, drain) = collect(input, Instant::now(), options(10_000));
	assert!(matches!(outcome.ended, Ended::Protocol(_)), "{:?}", outcome.ended);
	assert_eq!(outcome.basis, Some(binary(&basis(1))));
	assert_eq!(outcome.snapshots, 1);
	writer.join().unwrap();
	assert!(drain.finish(Duration::from_secs(5)));
}

#[test]
fn a_stream_without_a_header_yields_nothing() {
	let (tx, input) = feed();
	tx.send(snapshot_frame(&basis(1))).unwrap();
	drop(tx);
	let (outcome, drain) = collect(input, Instant::now(), options(10_000));
	assert!(matches!(outcome.ended, Ended::Protocol(_)), "{:?}", outcome.ended);
	assert_eq!(outcome.basis, None);
	assert_eq!(outcome.snapshots, 0);
	assert!(drain.finish(Duration::from_secs(5)));
}

#[test]
fn an_empty_stream_ends_at_eof_with_nothing() {
	let (tx, input) = feed();
	drop(tx);
	let (outcome, drain) = collect(input, Instant::now(), options(10_000));
	assert_eq!(outcome.ended, Ended::Eof);
	assert_eq!(outcome.basis, None);
	assert!(drain.finish(Duration::from_secs(5)));
}

#[test]
fn a_backlog_of_snapshots_cannot_hold_collection_past_the_deadline() {
	// Far more valid frames than can be checked within the budget, all on
	// the wire before the clock starts, on a stream that stays open.
	let dim = 512;
	let rows = (0..dim).map(|i| (0..dim).map(|j| i64::from(i == j)).collect()).collect();
	let big = Basis::new(rows);
	let frame = snapshot_frame(&big);
	let (tx, input) = feed();
	tx.send(header_frame()).unwrap();
	for _ in 0..300 {
		tx.send(frame.clone()).unwrap();
	}

	let budget = Duration::from_millis(100);
	let t = Instant::now();
	let (outcome, drain) =
		collect(input, Instant::now(), Options::for_basis(budget, Duration::from_millis(50), dim));
	let took = t.elapsed();
	assert_eq!(outcome.ended, Ended::Deadline);
	assert!(took >= budget && took < Duration::from_secs(1), "{took:?}");
	assert_eq!(outcome.basis, Some(binary(&big)));
	assert!(outcome.last_snapshot_secs.unwrap() <= budget.as_secs_f64());

	drop(tx);
	assert!(drain.finish(Duration::from_secs(5)));
}
