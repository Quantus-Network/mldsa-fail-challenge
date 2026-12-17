//! The forgery-track analogue of [`crate::worker`]. `forge-worker`, the only
//! binary that links the forgery submission, [`serve_forger`]s contestant code
//! at one end of two pipes; the host drives it from the other through a
//! [`RemoteForger`], an ordinary [`Forger`] for [`drive_forger`]. Contestant
//! code therefore never shares a process with the candidate stream the trusted
//! sink reads: those frames are written by the host alone.
//!
//! The host sends the candidate length and the derived public key once. The
//! worker builds the forger from that public key, answers with its name, then
//! answers each step with its outcome and the whole candidate, framed as in
//! [`crate::stream`]. The requests end when the run does, which is how a step
//! still in progress learns that it was cancelled.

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

use qp_rusty_crystals_lattice_attack::{
	forgery::{Candidate, Forger, ForgeryInstance, PUBLIC_KEY_BYTES},
	Step, StepContext,
};

use crate::stream::{read_snapshot, write_frame};

/// Longest forger name the host accepts.
pub const MAX_NAME_LEN: usize = 256;

/// How often the host, while waiting for a step, checks whether the run was
/// cancelled under it.
const CANCEL_POLL: Duration = Duration::from_millis(5);

struct Request {
	step: u64,
	elapsed: Duration,
	remaining: Duration,
	soft_margin: Duration,
}

/// The worker's side: builds `forger` from the public key the host sends, then
/// answers on `responses` until the requests end or the forger is done. The
/// requests are read on their own thread, so a step in progress when they end
/// sees `ctx.cancelled()` turn true. The starting candidate is the all-zero
/// vector, as on the host.
pub fn serve_forger<F: Forger>(
	make: impl FnOnce(&ForgeryInstance) -> F,
	requests: impl Read + Send + 'static,
	mut responses: impl Write,
) -> io::Result<()> {
	let mut requests = BufReader::new(requests);
	let len = read_u32(&mut requests)? as usize;
	let mut public_key = [0u8; PUBLIC_KEY_BYTES];
	requests.read_exact(&mut public_key)?;
	let mut candidate = Candidate::zeros();
	if candidate.coeffs.len() != len {
		return Err(invalid(format!("host asked for {len} coefficients")));
	}
	let instance = ForgeryInstance::from_public_key(public_key);
	let mut forger = make(&instance);
	let name = forger.name();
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
		let outcome = forger.step(&mut candidate, &ctx);
		responses.write_all(&[outcome_byte(outcome)])?;
		write_candidate(&mut responses, &candidate)?;
		responses.flush()?;
		if outcome == Step::Done {
			break;
		}
	}
	Ok(())
}

/// The host's side: a forger whose steps are taken by the worker at the other
/// end of `requests` and `responses`.
pub struct RemoteForger {
	/// `None` once the run was cancelled: the requests are ended to tell the
	/// worker, since the driver's flags do not reach its process.
	requests: Mutex<Option<Box<dyn Write + Send>>>,
	responses: BufReader<Box<dyn Read + Send>>,
	len: usize,
	name: String,
}

impl RemoteForger {
	/// Tells the worker the candidate length and the derived public key, then
	/// waits for its name until `deadline` at the latest. The worker builds the
	/// contestant's forger from that public key and
	/// asks its name before it answers, so a submission that wedges while
	/// constructing itself is caught here, under the run's deadline rather
	/// than hanging the host; one that has not introduced itself by then has
	/// no step to count anyway. The read waits on a thread of its own, which
	/// ends when the worker's pipe does.
	pub fn connect(
		requests: impl Write + Send + 'static,
		responses: impl Read + Send + 'static,
		len: usize,
		public_key: &[u8; PUBLIC_KEY_BYTES],
		deadline: Instant,
	) -> io::Result<Self> {
		let mut requests: Box<dyn Write + Send> = Box::new(requests);
		requests.write_all(&(len as u32).to_le_bytes())?;
		requests.write_all(public_key)?;
		requests.flush()?;
		let (introduced, introduction) = mpsc::channel();
		thread::spawn(move || {
			let mut responses = BufReader::new(Box::new(responses) as Box<dyn Read + Send>);
			let _ = introduced.send(read_name(&mut responses).map(|name| (name, responses)));
		});
		let (name, responses) = introduction
			.recv_timeout(deadline.saturating_duration_since(Instant::now()))
			.map_err(|_| {
				io::Error::new(
					io::ErrorKind::TimedOut,
					"the worker did not introduce itself by the deadline",
				)
			})??;
		Ok(RemoteForger { requests: Mutex::new(Some(requests)), responses, len, name })
	}

	fn exchange(&mut self, candidate: &mut Candidate, ctx: &StepContext) -> io::Result<Step> {
		let mut request = Vec::with_capacity(32);
		for value in
			[ctx.step, nanos(ctx.elapsed()), nanos(ctx.remaining()), nanos(ctx.soft_margin)]
		{
			request.extend_from_slice(&value.to_le_bytes());
		}
		let RemoteForger { requests, responses, len, .. } = self;
		let requests = &*requests;
		{
			let mut requests = requests.lock().unwrap_or_else(|e| e.into_inner());
			let requests = requests.as_mut().ok_or_else(|| ended("the requests"))?;
			requests.write_all(&request)?;
			requests.flush()?;
		}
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
			let outcome = read_response(responses, *len, candidate);
			drop(answered);
			outcome
		})
	}
}

impl Forger for RemoteForger {
	fn name(&self) -> String {
		self.name.clone()
	}

	/// A worker that fails mid-run ends the run on its last counted candidate,
	/// as a panicking forger would. One that goes away once the run was
	/// cancelled has merely been ended, and unwinds without a word.
	fn step(&mut self, candidate: &mut Candidate, ctx: &StepContext) -> Step {
		match self.exchange(candidate, ctx) {
			Ok(outcome) => outcome,
			Err(e) if ctx.cancelled() => panic::resume_unwind(Box::new(e)),
			Err(e) => panic!("worker: {e}"),
		}
	}
}

fn read_response(
	responses: &mut impl Read,
	len: usize,
	candidate: &mut Candidate,
) -> io::Result<Step> {
	let mut outcome = [0u8];
	responses.read_exact(&mut outcome)?;
	let outcome = match outcome[0] {
		0 => Step::Continue,
		1 => Step::Done,
		byte => return Err(invalid(format!("unknown step outcome {byte}"))),
	};
	*candidate = read_candidate(responses, len)?;
	Ok(outcome)
}

fn write_candidate(w: &mut impl Write, candidate: &Candidate) -> io::Result<()> {
	let mut body = Vec::new();
	candidate.write_binary(&mut body)?;
	write_frame(w, &body)
}

fn read_candidate(r: &mut impl Read, len: usize) -> io::Result<Candidate> {
	let frame =
		read_snapshot(r, Candidate::max_binary_len(len))?.ok_or_else(|| ended("the stream"))?;
	Candidate::read_binary(frame.as_slice(), len)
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

fn read_name(r: &mut impl Read) -> io::Result<String> {
	let name_len = read_u32(r)? as usize;
	if name_len > MAX_NAME_LEN {
		return Err(invalid(format!(
			"a {name_len} byte name exceeds the {MAX_NAME_LEN} byte bound"
		)));
	}
	let mut name = vec![0u8; name_len];
	r.read_exact(&mut name)?;
	String::from_utf8(name).map_err(|_| invalid("the name is not UTF-8"))
}

fn read_u32(r: &mut impl Read) -> io::Result<u32> {
	let mut bytes = [0u8; 4];
	r.read_exact(&mut bytes)?;
	Ok(u32::from_le_bytes(bytes))
}

fn ended(what: &str) -> io::Error {
	io::Error::new(io::ErrorKind::UnexpectedEof, format!("{what} ended"))
}

fn invalid(msg: impl Into<String>) -> io::Error {
	io::Error::new(io::ErrorKind::InvalidData, msg.into())
}
