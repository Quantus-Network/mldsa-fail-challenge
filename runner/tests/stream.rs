//! The framing `bench` writes and `runner sink` reads.

use qp_rusty_crystals_lattice_attack::Basis;
use runner::stream::{max_frame_len, read_header, read_snapshot, write_header, write_snapshot};

fn basis(x: i64) -> Basis {
	Basis::new(vec![vec![x, 0], vec![1, x + 1]])
}

fn binary(b: &Basis) -> Vec<u8> {
	let mut out = Vec::new();
	b.write_binary(&mut out).unwrap();
	out
}

#[test]
fn frames_round_trip() {
	let mut wire = Vec::new();
	write_header(&mut wire).unwrap();
	write_snapshot(&mut wire, &basis(3)).unwrap();
	write_snapshot(&mut wire, &basis(4)).unwrap();

	let mut r = wire.as_slice();
	read_header(&mut r).unwrap();
	let max = max_frame_len(2);
	assert_eq!(read_snapshot(&mut r, max).unwrap(), Some(binary(&basis(3))));
	assert_eq!(read_snapshot(&mut r, max).unwrap(), Some(binary(&basis(4))));
	assert_eq!(read_snapshot(&mut r, max).unwrap(), None);
}

#[test]
fn a_truncated_frame_is_an_error_not_an_end_of_stream() {
	let mut wire = Vec::new();
	write_header(&mut wire).unwrap();
	write_snapshot(&mut wire, &basis(3)).unwrap();
	let cut = wire.len() - 1;
	let mut r = &wire[..cut];
	read_header(&mut r).unwrap();
	assert!(read_snapshot(&mut r, max_frame_len(2)).is_err());

	// A partial length prefix is truncated too.
	let mut r = &wire[..wire.len() - binary(&basis(3)).len() - 2];
	read_header(&mut r).unwrap();
	assert!(read_snapshot(&mut r, max_frame_len(2)).is_err());
}

#[test]
fn the_header_is_required() {
	let mut wire = Vec::new();
	write_snapshot(&mut wire, &basis(3)).unwrap();
	assert!(read_header(&mut wire.as_slice()).is_err());
	assert!(read_header(&mut b"mldsa.fail basis v1\n".as_slice()).is_err());
}

#[test]
fn an_oversized_length_is_refused_before_reading_the_body() {
	let mut wire = Vec::new();
	write_header(&mut wire).unwrap();
	wire.extend_from_slice(&u32::MAX.to_le_bytes());
	let mut r = wire.as_slice();
	read_header(&mut r).unwrap();
	let err = read_snapshot(&mut r, max_frame_len(2)).unwrap_err();
	assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
}

#[test]
fn max_frame_len_bounds_any_basis_of_the_dimension() {
	let worst = Basis::new(vec![vec![i64::MIN; 3]; 3]);
	assert!(binary(&worst).len() <= max_frame_len(3));
	assert!(max_frame_len(2048) < 1 << 31);
}
