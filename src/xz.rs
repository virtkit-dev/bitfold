//! xz streams through liblzma: decode one, find the preset that writes it again byte for
//! byte, and rebuild it. dpkg-deb and xz ≥ 5.6 use the multithreaded encoder, whose
//! block layout does not depend on the number of threads but differs from the
//! single-threaded encoder's.

use std::io::{self, Write};

use liblzma::stream::{Action, Check, MtStreamBuilder, PRESET_EXTREME, Status, Stream};

use crate::Error;
use crate::recipe::XzProfile;

const FEED: usize = 1 << 20;

/// Presets tried in order: dpkg-deb's and xz's default first.
const PRESETS: [u32; 10] = [6, 9, 1, 2, 3, 4, 5, 7, 8, 0];

fn check(id: u8) -> Option<Check> {
    Some(match id {
        0 => Check::None,
        1 => Check::Crc32,
        4 => Check::Crc64,
        10 => Check::Sha256,
        _ => return None,
    })
}

fn lerr(e: liblzma::stream::Error) -> io::Error {
    io::Error::other(e)
}

/// The stream at the start of `b`: its length and its content, at most `max_plain`
/// bytes. Stream padding after it is left to the caller.
pub fn decode(b: &[u8], max_plain: u64) -> Result<(usize, Vec<u8>), Error> {
    let xerr = |e: liblzma::stream::Error| Error::Xz(e.to_string());
    let mut s = Stream::new_stream_decoder(u64::MAX, 0).map_err(xerr)?;
    let mut plain = Vec::with_capacity(FEED);
    loop {
        let pos = usize::try_from(s.total_in()).map_err(|_| Error::TooLarge)?;
        let rest = b.get(pos..).ok_or(Error::Truncated)?;
        if plain.capacity() - plain.len() < FEED {
            plain.reserve(FEED);
        }
        let action = if rest.is_empty() {
            Action::Finish
        } else {
            Action::Run
        };
        let before = (s.total_in(), s.total_out());
        let status = s.process_vec(rest, &mut plain, action).map_err(xerr)?;
        if plain.len() as u64 > max_plain {
            return Err(Error::TooLarge);
        }
        if let Status::StreamEnd = status {
            let len = usize::try_from(s.total_in()).map_err(|_| Error::TooLarge)?;
            return Ok((len, plain));
        }
        if (s.total_in(), s.total_out()) == before && rest.is_empty() {
            return Err(Error::Truncated);
        }
    }
}

/// The dictionary size of each preset, 0 to 9.
const DICT: [u32; 10] = [
    1 << 18,
    1 << 20,
    1 << 21,
    1 << 22,
    1 << 22,
    1 << 23,
    1 << 23,
    1 << 24,
    1 << 25,
    1 << 26,
];

const LZMA2: u8 = 0x21;

fn varint(b: &[u8], pos: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for i in 0..9 {
        let byte = *b.get(*pos)?;
        *pos += 1;
        v |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

/// What the first block header of `stream` says the encoder was: its LZMA2 dictionary
/// size and whether it wrote the block's sizes, as only the multithreaded encoder does.
/// None for a stream without blocks; `Err` for one that no preset writes (other
/// filters, a dictionary that is no preset's).
fn first_block(stream: &[u8]) -> Result<Option<(u32, bool)>, ()> {
    let size = *stream.get(12).ok_or(())?;
    if size == 0 {
        // The index: no block.
        return Ok(None);
    }
    let flags = *stream.get(13).ok_or(())?;
    if flags & 0x03 != 0 {
        // More than one filter.
        return Err(());
    }
    let mut pos = 14;
    for bit in [0x40, 0x80] {
        if flags & bit != 0 {
            varint(stream, &mut pos).ok_or(())?;
        }
    }
    let id = varint(stream, &mut pos).ok_or(())?;
    let props = varint(stream, &mut pos).ok_or(())?;
    let dict_byte = *stream.get(pos).ok_or(())?;
    if id != u64::from(LZMA2) || props != 1 || dict_byte > 39 {
        return Err(());
    }
    let dict = (2 | u32::from(dict_byte & 1)) << (dict_byte / 2 + 11);
    let sizes = flags & 0xc0 == 0xc0;
    Ok(Some((dict, sizes)))
}

/// The first profile whose output for `plain` is `stream`. The first block header names
/// the dictionary, so at most two presets, and the encoder; only `extreme` is guessed.
pub fn find_profile(stream: &[u8], plain: &[u8]) -> Option<XzProfile> {
    let check_id = *stream.get(7)? & 0x0f;
    check(check_id)?;
    let block = first_block(stream).ok()?;
    let modes: &[bool] = match block {
        Some((_, sizes)) => {
            if sizes {
                &[true]
            } else {
                &[false]
            }
        }
        None => &[true, false],
    };
    for preset in PRESETS {
        if let Some((dict, _)) = block
            && DICT[preset as usize] != dict
        {
            continue;
        }
        for extreme in [false, true] {
            for &multithreaded in modes {
                let p = XzProfile {
                    preset,
                    extreme,
                    multithreaded,
                    check: check_id,
                };
                let mut c = crate::Compare::new(stream);
                if encode(p, plain, &mut c).is_ok() && c.done() {
                    return Some(p);
                }
            }
        }
    }
    None
}

pub fn rebuild(profile: XzProfile, plain: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    encode(profile, plain, out).map_err(|e| Error::Xz(e.to_string()))
}

fn encode(p: XzProfile, plain: &[u8], out: &mut dyn Write) -> io::Result<()> {
    let check = check(p.check).ok_or_else(|| io::Error::other("unknown xz check"))?;
    let preset = p.preset | if p.extreme { PRESET_EXTREME } else { 0 };
    let mut s = if p.multithreaded {
        MtStreamBuilder::new()
            .preset(preset)
            .check(check)
            .threads(1)
            .encoder()
            .map_err(lerr)?
    } else {
        Stream::new_easy_encoder(preset, check).map_err(lerr)?
    };
    let mut buf: Vec<u8> = Vec::with_capacity(FEED);
    let mut emit = |s: &mut Stream, input: &[u8], action: Action| -> io::Result<bool> {
        let mut input = input;
        loop {
            buf.clear();
            let before = s.total_in();
            let status = s.process_vec(input, &mut buf, action).map_err(lerr)?;
            out.write_all(&buf)?;
            let used = usize::try_from(s.total_in() - before).map_err(io::Error::other)?;
            input = input.get(used..).unwrap_or_default();
            if let Status::StreamEnd = status {
                return Ok(true);
            }
            if input.is_empty() && buf.len() < buf.capacity() && !matches!(action, Action::Finish) {
                return Ok(false);
            }
        }
    };
    for piece in plain.chunks(FEED) {
        emit(&mut s, piece, Action::Run)?;
    }
    while !emit(&mut s, &[], Action::Finish)? {}
    Ok(())
}
