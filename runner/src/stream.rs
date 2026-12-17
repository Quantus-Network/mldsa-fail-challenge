//! Framing for the snapshot stream `bench` writes on its standard output and
//! `runner sink` reads: a magic line, then every basis as a little-endian
//! `u32` length followed by that many bytes of [`Basis::write_binary`]
//! output. A frame is kept only once its last byte has arrived, so a stream
//! cut off anywhere leaves the sink with the previous complete basis.

use std::io::{self, Read, Write};

use qp_rusty_crystals_lattice_attack::Basis;

pub const MAGIC: &[u8] = b"mldsa.fail snapshots v1\n";

/// Largest frame body a `dim × dim` basis can produce.
pub fn max_frame_len(dim: usize) -> usize {
	Basis::max_binary_len(dim)
}

pub fn write_header(w: &mut impl Write) -> io::Result<()> {
	w.write_all(MAGIC)
}

pub fn write_snapshot(w: &mut impl Write, basis: &Basis) -> io::Result<()> {
	let mut body = Vec::new();
	basis.write_binary(&mut body)?;
	write_frame(w, &body)
}

/// Writes one already-serialized frame body: its little-endian `u32` length
/// then the bytes. The counterpart to [`read_snapshot`], and the framing both
/// the basis stream and the forgery-candidate stream share.
pub fn write_frame(w: &mut impl Write, body: &[u8]) -> io::Result<()> {
	let len = u32::try_from(body.len()).map_err(|_| invalid("frame too large"))?;
	w.write_all(&len.to_le_bytes())?;
	w.write_all(body)
}

/// `Ok(true)` once the header has been read, `Ok(false)` if the stream ended
/// before a single byte, an error for anything else.
pub fn read_header(r: &mut impl Read) -> io::Result<bool> {
	let mut magic = [0u8; MAGIC.len()];
	match read_full(r, &mut magic)? {
		0 => Ok(false),
		n if n < magic.len() => Err(invalid("stream ended inside the header")),
		_ if magic != MAGIC => Err(invalid("not a snapshot stream")),
		_ => Ok(true),
	}
}

/// The next frame body, or `None` at a clean end of stream. A frame longer
/// than `max_len` is refused before any of it is read.
pub fn read_snapshot(r: &mut impl Read, max_len: usize) -> io::Result<Option<Vec<u8>>> {
	let mut len = [0u8; 4];
	match read_full(r, &mut len)? {
		0 => return Ok(None),
		n if n < len.len() => return Err(invalid("stream ended inside a frame length")),
		_ => {},
	}
	let len = u32::from_le_bytes(len) as usize;
	if len > max_len {
		return Err(invalid(format!("frame of {len} bytes exceeds the {max_len} byte bound")));
	}
	let mut body = vec![0u8; len];
	if read_full(r, &mut body)? < len {
		return Err(invalid("stream ended inside a frame"));
	}
	Ok(Some(body))
}

/// Fills `buf` unless the stream ends first; returns the bytes read.
fn read_full(r: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
	let mut filled = 0;
	while filled < buf.len() {
		match r.read(&mut buf[filled..]) {
			Ok(0) => break,
			Ok(n) => filled += n,
			Err(e) if e.kind() == io::ErrorKind::Interrupted => {},
			Err(e) => return Err(e),
		}
	}
	Ok(filled)
}

fn invalid(msg: impl Into<String>) -> io::Error {
	io::Error::new(io::ErrorKind::InvalidData, msg.into())
}
