//! The protocol between the `bench` host and `bench-worker`: a reducer
//! served at one end of two pipes behaves, under the harness at the other
//! end, like one in the same process.

use std::{
	io::{self, Read, Write},
	panic::{self, AssertUnwindSafe},
	sync::{
		atomic::{AtomicBool, Ordering},
		mpsc, Arc,
	},
	thread::{self, JoinHandle},
	time::{Duration, Instant},
};

use qp_rusty_crystals_lattice_attack::{
	harness::NullObserver, run, Basis, Budget, Instance, Reducer, Step, StepContext, Termination,
	Variant,
};
use runner::{
	stream::{read_snapshot, write_snapshot},
	worker::{serve, RemoteReducer, MAX_NAME_LEN},
};

fn instance() -> Instance {
	Instance::generate(Variant::MlDsa44, [1u8; 32], 8, 6).unwrap()
}

fn budget(ms: u64) -> Budget {
	let mut b = Budget::new(Duration::from_millis(ms));
	b.grace = Duration::from_millis(200);
	b.soft_margin = Duration::from_millis(15);
	b
}

/// Serves `reducer` on a thread and connects a host to it.
fn connected(
	reducer: impl Reducer + 'static,
	start: &Basis,
) -> (RemoteReducer, JoinHandle<io::Result<()>>) {
	let (host_reads, worker_writes) = io::pipe().unwrap();
	let (worker_reads, host_writes) = io::pipe().unwrap();
	let served = thread::spawn(move || serve(reducer, worker_reads, worker_writes));
	let remote = RemoteReducer::connect(host_writes, host_reads, start).unwrap();
	(remote, served)
}

struct DoneAfter(u64);

impl Reducer for DoneAfter {
	fn name(&self) -> String {
		"done-after".into()
	}
	fn step(&mut self, basis: &mut Basis, ctx: &StepContext) -> Step {
		basis.rows.reverse();
		if ctx.step + 1 >= self.0 {
			Step::Done
		} else {
			Step::Continue
		}
	}
}

#[test]
fn a_served_reducer_runs_under_the_harness_like_a_local_one() {
	let inst = instance();
	let (remote, served) = connected(DoneAfter(3), &inst.start_basis());
	let r = run(&inst, remote, &budget(5_000), &mut NullObserver);
	assert_eq!(r.reducer, "done-after");
	assert_eq!(r.termination, Termination::Done);
	assert_eq!(r.counted_steps, 3);
	let mut expected = inst.start_basis();
	expected.rows.reverse();
	assert_eq!(r.basis.unwrap(), expected);
	assert!(matches!(r.result, Some(Ok(_))), "{:?}", r.result);
	served.join().unwrap().unwrap();
}

/// Reports the clock it was handed, then stops.
struct ReportsClock(mpsc::Sender<(u64, Duration, Duration, Duration)>);

impl Reducer for ReportsClock {
	fn name(&self) -> String {
		"reports-clock".into()
	}
	fn step(&mut self, basis: &mut Basis, ctx: &StepContext) -> Step {
		basis.rows.swap(0, 1);
		self.0
			.send((ctx.step, ctx.elapsed(), ctx.remaining(), ctx.soft_margin))
			.unwrap();
		Step::Done
	}
}

#[test]
fn the_worker_sees_the_clock_the_host_describes() {
	let (tx, rx) = mpsc::channel();
	let start = Basis::new(vec![vec![1, 0], vec![0, 1]]);
	let (mut remote, served) = connected(ReportsClock(tx), &start);
	let now = Instant::now();
	let ctx = StepContext::new(
		now - Duration::from_secs(1),
		now + Duration::from_secs(2),
		Duration::from_millis(50),
		7,
		Arc::new(AtomicBool::new(false)),
	);
	let mut basis = start.clone();
	assert_eq!(remote.step(&mut basis, &ctx), Step::Done);
	assert_eq!(basis.rows, vec![vec![0, 1], vec![1, 0]]);

	let (step, elapsed, remaining, soft_margin) = rx.recv().unwrap();
	assert_eq!(step, 7);
	assert!(elapsed >= Duration::from_secs(1) && elapsed < Duration::from_millis(1_500));
	assert!(remaining > Duration::from_millis(1_500) && remaining <= Duration::from_secs(2));
	assert_eq!(soft_margin, Duration::from_millis(50));
	served.join().unwrap().unwrap();
}

struct PanicsAfterOne;

impl Reducer for PanicsAfterOne {
	fn name(&self) -> String {
		"panics-after-one".into()
	}
	fn step(&mut self, basis: &mut Basis, ctx: &StepContext) -> Step {
		if ctx.step == 0 {
			basis.rows.reverse();
			Step::Continue
		} else {
			panic!("reducer bug");
		}
	}
}

#[test]
fn a_worker_that_dies_mid_run_ends_the_run_on_the_last_snapshot() {
	let inst = instance();
	let (remote, served) = connected(PanicsAfterOne, &inst.start_basis());
	let r = run(&inst, remote, &budget(5_000), &mut NullObserver);
	assert_eq!(r.termination, Termination::ReducerPanicked);
	assert_eq!(r.counted_steps, 1);
	let mut expected = inst.start_basis();
	expected.rows.reverse();
	assert_eq!(r.basis.unwrap(), expected);
	assert!(served.join().is_err());
}

/// Waits to be cancelled.
struct Hang;

impl Reducer for Hang {
	fn name(&self) -> String {
		"hang".into()
	}
	fn step(&mut self, _basis: &mut Basis, ctx: &StepContext) -> Step {
		while !ctx.cancelled() {
			thread::sleep(Duration::from_millis(1));
		}
		Step::Continue
	}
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

/// The watchdog ends the run while the worker's step is still running;
/// the worker's step learns of it and the worker ends on its own, without
/// anyone killing its process.
#[test]
fn the_watchdog_cancels_a_step_in_progress_at_the_worker() {
	let inst = instance();
	let (remote, served) = connected(Hang, &inst.start_basis());
	let mut b = budget(50);
	b.grace = Duration::from_millis(50);
	let r = run(&inst, remote, &b, &mut NullObserver);
	assert_eq!(r.termination, Termination::Watchdog);
	assert_eq!(r.counted_steps, 0);
	assert!(finishes_within(&served, Duration::from_secs(5)), "the worker never saw the end");
	served.join().unwrap().unwrap();
}

/// Reverses the basis, then waits to be cancelled.
struct ReverseThenWait;

impl Reducer for ReverseThenWait {
	fn name(&self) -> String {
		"reverse-then-wait".into()
	}
	fn step(&mut self, basis: &mut Basis, ctx: &StepContext) -> Step {
		basis.rows.reverse();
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
	let inst = instance();
	let (remote, served) = connected(ReverseThenWait, &inst.start_basis());
	let b = budget(5_000);
	thread::spawn({
		let cancel = b.cancel.clone();
		move || {
			thread::sleep(Duration::from_millis(100));
			cancel.store(true, Ordering::Relaxed);
		}
	});
	let r = run(&inst, remote, &b, &mut NullObserver);
	assert_eq!(r.termination, Termination::Cancelled);
	assert_eq!(r.counted_steps, 1);
	assert!(r.elapsed_secs < 1.0, "{}", r.elapsed_secs);
	let mut expected = inst.start_basis();
	expected.rows.reverse();
	assert_eq!(r.basis.unwrap(), expected);
	served.join().unwrap().unwrap();
}

/// The host played by hand: the setup, then one request, then the end of
/// the requests while that step is still running.
#[test]
fn the_end_of_the_requests_cancels_a_step_in_progress() {
	let start = Basis::new(vec![vec![1, 0], vec![0, 1]]);
	let (mut host_reads, worker_writes) = io::pipe().unwrap();
	let (worker_reads, mut host_writes) = io::pipe().unwrap();
	let served = thread::spawn(move || serve(Hang, worker_reads, worker_writes));
	host_writes.write_all(&2u32.to_le_bytes()).unwrap();
	write_snapshot(&mut host_writes, &start).unwrap();
	let mut len = [0u8; 4];
	host_reads.read_exact(&mut len).unwrap();
	let mut name = vec![0u8; u32::from_le_bytes(len) as usize];
	host_reads.read_exact(&mut name).unwrap();
	assert_eq!(name, b"hang");

	let mut request = Vec::new();
	for word in [0u64, 0, 60_000_000_000, 0] {
		request.extend_from_slice(&word.to_le_bytes());
	}
	host_writes.write_all(&request).unwrap();
	thread::sleep(Duration::from_millis(50));
	drop(host_writes);
	let t = Instant::now();
	served.join().unwrap().unwrap();
	assert!(t.elapsed() < Duration::from_secs(5));

	// The cancelled step still answered.
	let mut outcome = [0u8];
	host_reads.read_exact(&mut outcome).unwrap();
	assert_eq!(outcome, [0]);
	assert_eq!(
		read_snapshot(&mut host_reads, 1 << 20).unwrap().map(|b| Basis::read_binary(
			b.as_slice(),
			2
		)
		.unwrap()),
		Some(start)
	);
	let mut rest = Vec::new();
	host_reads.read_to_end(&mut rest).unwrap();
	assert!(rest.is_empty());
}

/// Plays a worker by hand: reads the setup, answers the name, then whatever
/// `reply` says.
fn fake_worker(
	name: &[u8],
	reply: impl FnOnce(&mut io::PipeWriter) + Send + 'static,
) -> (RemoteReducer, Basis) {
	let start = Basis::new(vec![vec![1, 0], vec![0, 1]]);
	let (host_reads, mut worker_writes) = io::pipe().unwrap();
	let (mut worker_reads, host_writes) = io::pipe().unwrap();
	let name = name.to_vec();
	thread::spawn(move || {
		let mut dim = [0u8; 4];
		worker_reads.read_exact(&mut dim).unwrap();
		read_snapshot(&mut worker_reads, 1 << 20).unwrap().unwrap();
		worker_writes.write_all(&(name.len() as u32).to_le_bytes()).unwrap();
		worker_writes.write_all(&name).unwrap();
		let mut request = [0u8; 32];
		let _ = worker_reads.read_exact(&mut request);
		reply(&mut worker_writes);
	});
	(RemoteReducer::connect(host_writes, host_reads, &start).unwrap(), start)
}

fn step_once(remote: &mut RemoteReducer, basis: &mut Basis) -> Result<Step, String> {
	let ctx = StepContext::new(
		Instant::now(),
		Instant::now() + Duration::from_secs(60),
		Duration::ZERO,
		0,
		Arc::new(AtomicBool::new(false)),
	);
	panic::catch_unwind(AssertUnwindSafe(|| remote.step(basis, &ctx)))
		.map_err(|e| e.downcast::<String>().map(|s| *s).unwrap_or_default())
}

#[test]
fn a_reply_that_is_not_a_basis_of_the_dimension_fails_the_step() {
	let (mut remote, start) = fake_worker(b"fake", |w| {
		w.write_all(&[0]).unwrap();
		let three = Basis::new(vec![vec![1, 0, 0], vec![0, 1, 0], vec![0, 0, 1]]);
		write_snapshot(w, &three).unwrap();
	});
	let mut basis = start.clone();
	let err = step_once(&mut remote, &mut basis).unwrap_err();
	assert!(err.contains("unexpected dimension"), "{err}");
	assert_eq!(basis, start, "the basis is untouched");
}

#[test]
fn an_oversized_reply_is_refused_before_it_is_read() {
	let (mut remote, start) = fake_worker(b"fake", |w| {
		w.write_all(&[1]).unwrap();
		w.write_all(&u32::MAX.to_le_bytes()).unwrap();
	});
	let mut basis = start;
	let err = step_once(&mut remote, &mut basis).unwrap_err();
	assert!(err.contains("exceeds"), "{err}");
}

#[test]
fn a_name_beyond_the_bound_is_refused() {
	let start = Basis::new(vec![vec![1, 0], vec![0, 1]]);
	let (host_reads, mut worker_writes) = io::pipe().unwrap();
	let (mut worker_reads, host_writes) = io::pipe().unwrap();
	thread::spawn(move || {
		let mut setup = [0u8; 4];
		worker_reads.read_exact(&mut setup).unwrap();
		read_snapshot(&mut worker_reads, 1 << 20).unwrap().unwrap();
		worker_writes.write_all(&((MAX_NAME_LEN + 1) as u32).to_le_bytes()).unwrap();
		worker_writes.write_all(&vec![b'x'; MAX_NAME_LEN + 1]).unwrap();
	});
	let err = RemoteReducer::connect(host_writes, host_reads, &start).err().unwrap();
	assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
}
