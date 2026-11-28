//! Decoding a gzip response body (RFC 1952) a piece at a time, into a buffer of the
//! caller's size, so that a small download cannot unfold into a large allocation.
//!
//! Like browsers, the decoder is lenient about what follows the compressed data: the
//! checksum and length are not checked, further members are decoded too, and anything else
//! after a member is ignored.

use miniz_oxide::inflate::stream::{InflateState, inflate};
use miniz_oxide::{DataFormat, MZError, MZFlush, MZStatus};

/// The body is not gzip, or its compressed data is damaged.
#[derive(Debug, thiserror::Error)]
#[error("the gzip body cannot be decoded: {0}")]
pub(crate) struct GunzipError(&'static str);

const MAGIC: [u8; 2] = [0x1f, 0x8b];
const DEFLATE: u8 = 8;
// Header flags (RFC 1952, section 2.3.1).
const FHCRC: u8 = 1 << 1;
const FEXTRA: u8 = 1 << 2;
const FNAME: u8 = 1 << 3;
const FCOMMENT: u8 = 1 << 4;
/// CRC-32 and length after the compressed data.
const TRAILER: usize = 8;

/// Where in a member the decoder is. The parts of the header follow each other in this
/// order; the flags say which are there.
enum At {
    /// The ten fixed bytes, `got` of them read so far.
    Fixed {
        got: usize,
        bytes: [u8; 10],
    },
    /// The two length bytes of the extra field.
    ExtraLength {
        flags: u8,
        got: usize,
        bytes: [u8; 2],
    },
    Extra {
        flags: u8,
        left: usize,
    },
    Name {
        flags: u8,
    },
    Comment {
        flags: u8,
    },
    HeaderCrc {
        left: usize,
    },
    Deflate,
    Trailer {
        left: usize,
    },
    /// After something that is not another member: the rest is ignored.
    Ignore,
}

pub(crate) struct Gunzip {
    at: At,
    /// Members decoded to their end.
    members: usize,
    inflate: Box<InflateState>,
}

impl Gunzip {
    pub(crate) fn new() -> Gunzip {
        Gunzip {
            at: At::Fixed {
                got: 0,
                bytes: [0; 10],
            },
            members: 0,
            inflate: InflateState::new_boxed(DataFormat::Raw),
        }
    }

    /// Decodes from `input` into `output` and returns how many bytes it read and wrote.
    /// Both zero means it needs more input (or room in `output`). Call it with an empty
    /// `input` after a call that filled `output`: decoded bytes may be waiting.
    pub(crate) fn decode(
        &mut self,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(usize, usize), GunzipError> {
        let mut read = 0;
        while read < input.len() || matches!(self.at, At::Deflate) {
            let rest = &input[read..];
            match &mut self.at {
                At::Deflate => {
                    let result = inflate(&mut self.inflate, rest, output, MZFlush::None);
                    read += result.bytes_consumed;
                    match result.status {
                        Ok(MZStatus::StreamEnd) => {
                            self.members += 1;
                            self.at = At::Trailer { left: TRAILER };
                        }
                        // Buf: nothing to read or no room to write, which is no error here.
                        Ok(_) | Err(MZError::Buf) => {}
                        Err(_) => return Err(GunzipError("damaged compressed data")),
                    }
                    // Whatever was written, the caller takes it before the next call.
                    return Ok((read, result.bytes_written));
                }
                At::Ignore => read = input.len(),
                _ => read += self.header(rest)?,
            }
        }
        Ok((read, 0))
    }

    /// Reads header or trailer bytes from `input`, which is not empty, and returns how many.
    fn header(&mut self, input: &[u8]) -> Result<usize, GunzipError> {
        /// What follows the part of the header before `part`, by the flags.
        fn next(flags: u8, part: u8) -> At {
            if part < FEXTRA && flags & FEXTRA != 0 {
                At::ExtraLength {
                    flags,
                    got: 0,
                    bytes: [0; 2],
                }
            } else if part < FNAME && flags & FNAME != 0 {
                At::Name { flags }
            } else if part < FCOMMENT && flags & FCOMMENT != 0 {
                At::Comment { flags }
            } else if flags & FHCRC != 0 {
                At::HeaderCrc { left: 2 }
            } else {
                At::Deflate
            }
        }
        /// Copies from `input` into `bytes[*got..]`; true when `bytes` is full.
        fn fill(bytes: &mut [u8], got: &mut usize, input: &[u8]) -> (usize, bool) {
            let take = input.len().min(bytes.len() - *got);
            bytes[*got..*got + take].copy_from_slice(&input[..take]);
            *got += take;
            (take, *got == bytes.len())
        }
        /// Skips up to `left` bytes; true when none are left.
        fn skip(left: &mut usize, input: &[u8]) -> (usize, bool) {
            let take = input.len().min(*left);
            *left -= take;
            (take, *left == 0)
        }
        /// Skips a zero-terminated string; true when its end was found.
        fn skip_string(input: &[u8]) -> (usize, bool) {
            match input.iter().position(|&b| b == 0) {
                Some(end) => (end + 1, true),
                None => (input.len(), false),
            }
        }

        let (read, then) = match &mut self.at {
            At::Fixed { got, bytes } => {
                let (read, full) = fill(bytes, got, input);
                // What follows a member and is not gzip is ignored, as soon as it shows.
                let seen = &bytes[..(*got).min(2)];
                if seen != &MAGIC[..seen.len()] || (*got > 2 && bytes[2] != DEFLATE) {
                    if self.members == 0 {
                        return Err(GunzipError("not gzip"));
                    }
                    (input.len(), Some(At::Ignore))
                } else if full {
                    self.inflate.reset(DataFormat::Raw);
                    // 0: no optional part read yet.
                    (read, Some(next(bytes[3], 0)))
                } else {
                    (read, None)
                }
            }
            At::ExtraLength { flags, got, bytes } => {
                let (read, full) = fill(bytes, got, input);
                let then = full.then(|| match usize::from(u16::from_le_bytes(*bytes)) {
                    0 => next(*flags, FEXTRA),
                    left => At::Extra {
                        flags: *flags,
                        left,
                    },
                });
                (read, then)
            }
            At::Extra { flags, left } => {
                let (read, done) = skip(left, input);
                (read, done.then(|| next(*flags, FEXTRA)))
            }
            At::Name { flags } => {
                let (read, done) = skip_string(input);
                (read, done.then(|| next(*flags, FNAME)))
            }
            At::Comment { flags } => {
                let (read, done) = skip_string(input);
                (read, done.then(|| next(*flags, FCOMMENT)))
            }
            At::HeaderCrc { left } => {
                let (read, done) = skip(left, input);
                (read, done.then_some(At::Deflate))
            }
            At::Trailer { left } => {
                let (read, done) = skip(left, input);
                let then = done.then_some(At::Fixed {
                    got: 0,
                    bytes: [0; 10],
                });
                (read, then)
            }
            At::Deflate | At::Ignore => unreachable!("decode() handles these"),
        };
        if let Some(then) = then {
            self.at = then;
        }
        Ok(read)
    }
}

#[cfg(test)]
mod tests {
    use miniz_oxide::deflate::compress_to_vec;

    use super::*;

    /// A gzip member holding `data`, with the optional header parts that `flags` names.
    fn member(data: &[u8], flags: u8) -> Vec<u8> {
        let mut out = vec![0x1f, 0x8b, 8, flags, 0, 0, 0, 0, 0, 0xff];
        if flags & FEXTRA != 0 {
            out.extend_from_slice(&[5, 0, 1, 2, 3, 0, 4]);
        }
        if flags & FNAME != 0 {
            out.extend_from_slice(b"page.html\0");
        }
        if flags & FCOMMENT != 0 {
            out.extend_from_slice(b"a comment\0");
        }
        if flags & FHCRC != 0 {
            out.extend_from_slice(&[0xaa, 0xbb]);
        }
        out.extend_from_slice(&compress_to_vec(data, 6));
        // The checksum and length, which the decoder does not check.
        out.extend_from_slice(&[0; 8]);
        out
    }

    /// Decodes `encoded` given `step` bytes at a time into a buffer of `room` bytes.
    fn decode(encoded: &[u8], step: usize, room: usize) -> Result<Vec<u8>, GunzipError> {
        let mut gunzip = Gunzip::new();
        let mut buffer = vec![0; room];
        let mut decoded = Vec::new();
        for piece in encoded.chunks(step) {
            let mut piece = piece;
            loop {
                let (read, written) = gunzip.decode(piece, &mut buffer)?;
                decoded.extend_from_slice(&buffer[..written]);
                piece = &piece[read..];
                if read == 0 && written == 0 {
                    assert!(piece.is_empty(), "the decoder stalled");
                    break;
                }
            }
        }
        Ok(decoded)
    }

    fn page() -> Vec<u8> {
        (0..40_000u32)
            .flat_map(|i| format!("<p class=\"c{}\">{i}</p>", i % 97).into_bytes())
            .collect()
    }

    #[test]
    fn decodes_whatever_the_sizes_of_the_pieces_and_of_the_buffer() {
        let page = page();
        let encoded = member(&page, 0);
        for (step, room) in [
            (1, 1),
            (1, 4096),
            (7, 13),
            (4096, 100),
            (usize::MAX, 16_384),
        ] {
            let step = step.min(encoded.len());
            assert!(
                decode(&encoded, step, room).unwrap() == page,
                "{step} {room}"
            );
        }
    }

    #[test]
    fn skips_every_optional_part_of_the_header() {
        for flags in 0..32u8 {
            let flags = flags & (FHCRC | FEXTRA | FNAME | FCOMMENT);
            let encoded = member(b"<html>", flags);
            for step in [1, 3, encoded.len()] {
                assert_eq!(decode(&encoded, step, 64).unwrap(), b"<html>", "{flags:#x}");
            }
        }
    }

    #[test]
    fn decodes_every_member_and_ignores_what_is_not_one() {
        let mut encoded = member(b"<html>", 0);
        encoded.extend_from_slice(&member(b"<body>", FNAME));
        encoded.extend_from_slice(b"\0\0padding that is not gzip");
        for step in [1, 5, encoded.len()] {
            assert_eq!(decode(&encoded, step, 64).unwrap(), b"<html><body>");
        }
    }

    #[test]
    fn refuses_what_is_not_gzip_and_damaged_data() {
        assert!(decode(b"<!doctype html><html>", 4, 64).is_err());
        // Another compression method.
        assert!(decode(&[0x1f, 0x8b, 9, 0, 0, 0, 0, 0, 0, 0xff, 1], 16, 64).is_err());
        // A block of the reserved type, at the start and after a member.
        let damaged = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff, 0x07, 0, 0, 0];
        assert!(decode(&damaged, 16, 64).is_err());
        let mut encoded = member(&page(), 0);
        encoded.extend_from_slice(&damaged);
        assert!(decode(&encoded, 512, 4096).is_err());
    }

    #[test]
    fn a_body_cut_short_decodes_as_far_as_it_goes() {
        let page = page();
        let encoded = member(&page, 0);
        let decoded = decode(&encoded[..encoded.len() / 2], 1024, 4096).unwrap();
        assert!(!decoded.is_empty() && page.starts_with(&decoded));
    }
}
