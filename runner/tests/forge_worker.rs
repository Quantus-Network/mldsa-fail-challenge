//! The protocol between the `forge` host and `forge-worker`: a forger served at
//! one end of two pipes behaves, under the driver at the other end, like one in
//! the same process.

use std::{
	io::{self, Read},
	sync::{
		atomic::{AtomicBool, Ordering},
		mpsc, Arc, Mutex,
	},
	thread::{self, JoinHandle},
	time::{Duration, Instant},
};

use qp_rusty_crystals_lattice_attack::{
	drive_forger,
	forgery::{Candidate, Forger, ForgeryInstance, PUBLIC_KEY_BYTES, Z_LEN},
	harness::Budget,
	Step, StepContext, Termination,
};
use runner::forge_worker::{serve_forger, RemoteForger};

fn budget(ms: u64) -> Budget {
	let mut b = Budget::new(Duration::from_millis(ms));
	b.soft_margin = Duration::from_millis(15);
	b
}

fn public_key() -> [u8; PUBLIC_KEY_BYTES] {
	[7u8; PUBLIC_KEY_BYTES]
}

/// Serves `forger` on a thread and connects a host to it.
fn connected(forger: impl Forger + 'static) -> (RemoteForger, JoinHandle<io::Result<()>>) {
	let (host_reads, worker_writes) = io::pipe().unwrap();
	let (worker_reads, host_writes) = io::pipe().unwrap();
	let served =
		thread::spawn(move || serve_forger(|_instance| forger, worker_reads, worker_writes));
	let deadline = Instant::now() + Duration::from_secs(5);
	let remote =
		RemoteForger::connect(host_writes, host_reads, Z_LEN, &public_key(), deadline).unwrap();
	(remote, served)
}

/// Whether `served` returns within `within`, by polling; a join could wait
/// forever.
fn finishes_within(served: &JoinHandle<io::Result<()>>, within: Duration) -> bool {
	let t = Instant::now();
	while !served.is_finished() {
		if t.elapsed() > within {
			return false;
		}
		thread::sleep(Duration::from_millis(5));
	}
	true
}

/// Sets every coefficient to `self.0`, then stops.
struct Fill(i64);

impl Forger for Fill {
	fn name(&self) -> String {
		"fill".into()
	}
	fn step(&mut self, candidate: &mut Candidate, _ctx: &StepContext) -> Step {
		candidate.coeffs.iter_mut().for_each(|c| *c = self.0);
		Step::Done
	}
}

#[test]
fn a_served_forger_runs_under_the_driver_like_a_local_one() {
	let (remote, served) = connected(Fill(42));
	assert_eq!(remote.name(), "fill");

	let mut deliveries = 0u64;
	let (candidate, termination) = drive_forger(remote, &budget(5_000), |_, _| deliveries += 1);

	assert_eq!(termination, Termination::Done);
	assert_eq!(candidate.coeffs, vec![42; Z_LEN]);
	// The all-zero start, then the one filled candidate.
	assert_eq!(deliveries, 2);
	served.join().unwrap().unwrap();
}

/// Reports the clock it was handed, then stops.
struct ReportsClock(mpsc::Sender<(u64, Duration, Duration, Duration)>);

impl Forger for ReportsClock {
	fn name(&self) -> String {
		"reports-clock".into()
	}
	fn step(&mut self, _candidate: &mut Candidate, ctx: &StepContext) -> Step {
		self.0
			.send((ctx.step, ctx.elapsed(), ctx.remaining(), ctx.soft_margin))
			.unwrap();
		Step::Done
	}
}

#[test]
fn the_worker_sees_the_clock_the_host_describes() {
	let (tx, rx) = mpsc::channel();
	let (mut remote, served) = connected(ReportsClock(tx));
	let now = Instant::now();
	let ctx = StepContext::new(
		now - Duration::from_secs(1),
		now + Duration::from_secs(2),
		Duration::from_millis(50),
		7,
		Arc::new(AtomicBool::new(false)),
	);
	let mut candidate = Candidate::zeros();
	assert_eq!(remote.step(&mut candidate, &ctx), Step::Done);

	let (step, elapsed, remaining, soft_margin) = rx.recv().unwrap();
	assert_eq!(step, 7);
	assert!(elapsed >= Duration::from_secs(1) && elapsed < Duration::from_millis(1_500));
	assert!(remaining > Duration::from_millis(1_500) && remaining <= Duration::from_secs(2));
	assert_eq!(soft_margin, Duration::from_millis(50));
	served.join().unwrap().unwrap();
}

/// Fills the candidate with `self.0`, then waits to be cancelled.
struct FillThenWait(i64);

impl Forger for FillThenWait {
	fn name(&self) -> String {
		"fill-then-wait".into()
	}
	fn step(&mut self, candidate: &mut Candidate, ctx: &StepContext) -> Step {
		candidate.coeffs.iter_mut().for_each(|c| *c = self.0);
		while !ctx.cancelled() {
			thread::sleep(Duration::from_millis(1));
		}
		Step::Continue
	}
}

/// The operator's flag reaches a step in progress at the worker, and the
/// step it ends still counts.
#[test]
fn the_cancel_flag_reaches_a_step_in_progress_at_the_worker() {
	let (remote, served) = connected(FillThenWait(5));
	let b = budget(5_000);
	thread::spawn({
		let cancel = b.cancel.clone();
		move || {
			thread::sleep(Duration::from_millis(100));
			cancel.store(true, Ordering::Relaxed);
		}
	});
	let t = Instant::now();
	let (candidate, termination) = drive_forger(remote, &b, |_, _| {});
	assert_eq!(termination, Termination::Cancelled);
	assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
	assert_eq!(candidate.coeffs, vec![5; Z_LEN]);
	served.join().unwrap().unwrap();
}

/// The watchdog ends the run while the worker's step is still running; the
/// worker's step learns of it and the worker ends on its own, without anyone
/// killing its process.
#[test]
fn the_watchdog_cancels_a_step_in_progress_at_the_worker() {
	let (remote, served) = connected(FillThenWait(5));
	let mut b = budget(50);
	b.grace = Duration::from_millis(50);
	let (candidate, termination) = drive_forger(remote, &b, |_, _| {});
	assert_eq!(termination, Termination::Watchdog);
	assert_eq!(candidate, Candidate::zeros(), "a step ended past the deadline does not count");
	assert!(finishes_within(&served, Duration::from_secs(5)), "the worker never saw the end");
	served.join().unwrap().unwrap();
}

/// A worker that never finishes building its forger: the host gives it up at
/// the deadline instead of waiting on its introduction forever.
#[test]
fn a_worker_that_never_introduces_itself_is_given_up_at_the_deadline() {
	let (host_reads, worker_writes) = io::pipe().unwrap();
	let (mut worker_reads, host_writes) = io::pipe().unwrap();
	let stalled = thread::spawn(move || {
		let mut setup = vec![0u8; 4 + PUBLIC_KEY_BYTES];
		worker_reads.read_exact(&mut setup).unwrap();
		// Holds the reply pipe without answering. The extra byte arrives only
		// when the host gives up and drops its request pipe.
		let _ = worker_reads.read_exact(&mut [0u8; 1]);
		drop(worker_writes);
	});
	let t = Instant::now();
	let deadline = Instant::now() + Duration::from_millis(100);
	let err = RemoteForger::connect(host_writes, host_reads, Z_LEN, &public_key(), deadline)
		.err()
		.unwrap();
	assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
	assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
	stalled.join().unwrap();
}

/// The public key is an argument of the forger, not something it chooses.
#[test]
fn the_forger_is_built_with_the_public_key_the_host_sends() {
	let pk = public_key();
	let (host_reads, worker_writes) = io::pipe().unwrap();
	let (worker_reads, host_writes) = io::pipe().unwrap();
	let seen = Arc::new(Mutex::new([0u8; PUBLIC_KEY_BYTES]));
	let recorded = seen.clone();
	let served = thread::spawn(move || {
		serve_forger(
			move |instance| {
				*recorded.lock().unwrap() = *instance.public_key();
				Fill(1)
			},
			worker_reads,
			worker_writes,
		)
	});
	let deadline = Instant::now() + Duration::from_secs(5);
	let remote = RemoteForger::connect(host_writes, host_reads, Z_LEN, &pk, deadline).unwrap();
	assert_eq!(*seen.lock().unwrap(), pk);
	assert_eq!(ForgeryInstance::from_public_key(pk).public_key(), &*seen.lock().unwrap());
	drop(remote);
	served.join().unwrap().unwrap();
}
