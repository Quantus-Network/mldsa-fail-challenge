//! The protocol between the `forge` host and `forge-worker`: a forger served at
//! one end of two pipes behaves, under the driver at the other end, like one in
//! the same process.

use std::{
	io::{self},
	sync::{atomic::AtomicBool, mpsc, Arc},
	thread::{self, JoinHandle},
	time::{Duration, Instant},
};

use qp_rusty_crystals_lattice_attack::{
	drive_forger,
	forgery::{Candidate, Forger, Z_LEN},
	harness::Budget,
	Step, StepContext, Termination,
};
use runner::forge_worker::{serve_forger, RemoteForger};

fn budget(ms: u64) -> Budget {
	let mut b = Budget::new(Duration::from_millis(ms));
	b.soft_margin = Duration::from_millis(15);
	b
}

/// Serves `forger` on a thread and connects a host to it.
fn connected(forger: impl Forger + 'static) -> (RemoteForger, JoinHandle<io::Result<()>>) {
	let (host_reads, worker_writes) = io::pipe().unwrap();
	let (worker_reads, host_writes) = io::pipe().unwrap();
	let served = thread::spawn(move || serve_forger(forger, worker_reads, worker_writes));
	let remote = RemoteForger::connect(host_writes, host_reads, Z_LEN).unwrap();
	(remote, served)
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
