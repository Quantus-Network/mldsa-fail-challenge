//! Runs the reducer in a process of its own. `bench-worker`, the only binary
//! that links the submission, [`serve`]s contestant code at one end of two
//! pipes; the host drives it from the other through a [`RemoteReducer`], an
//! ordinary [`Reducer`] for the harness. Contestant code therefore never
//! shares a process with the snapshot stream: the frames the trusted sink
//! reads are written by the host's observer and nothing else.
//!
//! The host sends the dimension and the starting basis once, then one
//! request per step: the step index and the clock as the harness sees it.
//! The worker answers with its name, then with each step's outcome and the
//! whole basis. Bases travel as frames of [`crate::stream`], so the host
//! never holds more of the worker's output than one bounded frame. The
//! requests end when the run does, which is how a step still in progress
//! learns that it was cancelled.

use std::{
	io::{self, BufReader, Read, Write},
	panic,
	sync::{
		atomic::{AtomicBool, Ordering},
		mpsc::{self, RecvTimeoutError},
		Arc, Mutex,
	},
	thread,
	time::{Duration, Instant},
};

use qp_rusty_crystals_lattice_attack::{Basis, Reducer, Step, StepContext};

use crate::stream::{max_frame_len, read_snapshot, write_snapshot};

/// Longest reducer name the host accepts.
pub const MAX_NAME_LEN: usize = 256;

/// How often the host, while waiting for a step, checks whether the run was
/// cancelled under it.
const CANCEL_POLL: Duration = Duration::from_millis(5);

/// The clock of one step, as the host's harness sees it.
struct Request {
	step: u64,
	elapsed: Duration,
	remaining: Duration,
	soft_margin: Duration,
}

/// The worker's side: answers the host's `requests` on `responses` until
/// the requests end or the reducer is done. The requests are read on their
/// own thread, so a step in progress when they end sees `ctx.cancelled()`
/// turn true.
pub fn serve(
	mut reducer: impl Reducer,
	requests: impl Read + Send + 'static,
	mut responses: impl Write,
) -> io::Result<()> {
	let mut requests = BufReader::new(requests);
	let dim = read_u32(&mut requests)? as usize;
	let mut basis = Basis::read_binary(read_frame(&mut requests, dim)?.as_slice(), dim)?;
	let name = reducer.name();
	responses.write_all(&(name.len() as u32).to_le_bytes())?;
	responses.write_all(name.as_bytes())?;
	responses.flush()?;

	let stop = Arc::new(AtomicBool::new(false));
	let (tx, rx) = mpsc::channel();
	thread::spawn({
		let stop = stop.clone();
		move || {
			while let Ok(Some(request)) = read_request(&mut requests) {
				if tx.send(request).is_err() {
					break;
				}
			}
			stop.store(true, Ordering::Relaxed);
		}
	});
	for request in rx {
		let now = Instant::now();
		let ctx = StepContext::new(
			now.checked_sub(request.elapsed).unwrap_or(now),
			now + request.remaining,
			request.soft_margin,
			request.step,
			stop.clone(),
		);
		let outcome = reducer.step(&mut basis, &ctx);
		responses.write_all(&[outcome_byte(outcome)])?;
		write_snapshot(&mut responses, &basis)?;
		responses.flush()?;
		if outcome == Step::Done {
			break;
		}
	}
	Ok(())
}

/// The host's side: a reducer whose steps are taken by the worker at the
/// other end of `requests` and `responses`.
pub struct RemoteReducer {
	/// `None` once the run was cancelled: the requests are ended to tell the
	/// worker, since the harness's flags do not reach its process.
	requests: Mutex<Option<Box<dyn Write + Send>>>,
	responses: BufReader<Box<dyn Read + Send>>,
	dim: usize,
	name: String,
}

impl RemoteReducer {
	/// Hands the worker its starting basis and waits for its name.
	pub fn connect(
		requests: impl Write + Send + 'static,
		responses: impl Read + Send + 'static,
		start: &Basis,
	) -> io::Result<Self> {
		let mut requests: Box<dyn Write + Send> = Box::new(requests);
		let dim = start.len();
		requests.write_all(&(dim as u32).to_le_bytes())?;
		write_snapshot(&mut requests, start)?;
		requests.flush()?;
		let mut responses = BufReader::new(Box::new(responses) as Box<dyn Read + Send>);
		let len = read_u32(&mut responses)? as usize;
		if len > MAX_NAME_LEN {
			return Err(invalid(format!("a {len} byte name exceeds the {MAX_NAME_LEN} byte bound")));
		}
		let mut name = vec![0u8; len];
		responses.read_exact(&mut name)?;
		let name = String::from_utf8(name).map_err(|_| invalid("the name is not UTF-8"))?;
		Ok(RemoteReducer { requests: Mutex::new(Some(requests)), responses, dim, name })
	}

	fn exchange(&mut self, basis: &mut Basis, ctx: &StepContext) -> io::Result<Step> {
		let mut request = Vec::with_capacity(32);
		for value in
			[ctx.step, nanos(ctx.elapsed()), nanos(ctx.remaining()), nanos(ctx.soft_margin)]
		{
			request.extend_from_slice(&value.to_le_bytes());
		}
		let RemoteReducer { requests, responses, dim, .. } = self;
		let requests = &*requests;
		{
			let mut requests = requests.lock().unwrap_or_else(|e| e.into_inner());
			let requests = requests.as_mut().ok_or_else(|| ended("the requests"))?;
			requests.write_all(&request)?;
			requests.flush()?;
		}
		// Waiting for the response would hide a cancellation from the worker,
		// so a watcher ends the requests if the run is cancelled meanwhile.
		let (answered, waiting) = mpsc::channel::<()>();
		thread::scope(|scope| {
			scope.spawn(move || {
				while waiting.recv_timeout(CANCEL_POLL) == Err(RecvTimeoutError::Timeout) {
					if ctx.cancelled() {
						requests.lock().unwrap_or_else(|e| e.into_inner()).take();
						return;
					}
				}
			});
			let outcome = read_response(responses, *dim, basis);
			drop(answered);
			outcome
		})
	}
}

fn read_response(responses: &mut impl Read, dim: usize, basis: &mut Basis) -> io::Result<Step> {
	let mut outcome = [0u8];
	responses.read_exact(&mut outcome)?;
	let outcome = match outcome[0] {
		0 => Step::Continue,
		1 => Step::Done,
		byte => return Err(invalid(format!("unknown step outcome {byte}"))),
	};
	*basis = Basis::read_binary(read_frame(responses, dim)?.as_slice(), dim)?;
	Ok(outcome)
}

impl Reducer for RemoteReducer {
	fn name(&self) -> String {
		self.name.clone()
	}

	/// A worker that fails mid-run ends the run as a panicking reducer
	/// would: on the last counted snapshot. One that goes away once the run
	/// was cancelled has merely been ended, and unwinds without a word.
	fn step(&mut self, basis: &mut Basis, ctx: &StepContext) -> Step {
		match self.exchange(basis, ctx) {
			Ok(outcome) => outcome,
			Err(e) if ctx.cancelled() => panic::resume_unwind(Box::new(e)),
			Err(e) => panic!("worker: {e}"),
		}
	}
}

fn outcome_byte(outcome: Step) -> u8 {
	match outcome {
		Step::Continue => 0,
		Step::Done => 1,
	}
}

fn nanos(duration: Duration) -> u64 {
	u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

/// The next request, or `None` once the requests have ended.
fn read_request(r: &mut impl Read) -> io::Result<Option<Request>> {
	let mut bytes = [0u8; 32];
	match r.read_exact(&mut bytes) {
		Ok(()) => {},
		Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
		Err(e) => return Err(e),
	}
	let mut words = bytes.chunks_exact(8).map(|w| u64::from_le_bytes(w.try_into().unwrap()));
	let mut next = || words.next().unwrap();
	Ok(Some(Request {
		step: next(),
		elapsed: Duration::from_nanos(next()),
		remaining: Duration::from_nanos(next()),
		soft_margin: Duration::from_nanos(next()),
	}))
}

fn read_u32(r: &mut impl Read) -> io::Result<u32> {
	let mut bytes = [0u8; 4];
	r.read_exact(&mut bytes)?;
	Ok(u32::from_le_bytes(bytes))
}

/// One frame holding a basis of dimension `dim`, which the stream must not
/// end before.
fn read_frame(r: &mut impl Read, dim: usize) -> io::Result<Vec<u8>> {
	read_snapshot(r, max_frame_len(dim))?.ok_or_else(|| ended("the stream"))
}

fn ended(what: &str) -> io::Error {
	io::Error::new(io::ErrorKind::UnexpectedEof, format!("{what} ended"))
}

fn invalid(msg: impl Into<String>) -> io::Error {
	io::Error::new(io::ErrorKind::InvalidData, msg.into())
}
