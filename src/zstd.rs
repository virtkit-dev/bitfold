//! zstd frames: decode one, find the `zstd-codec` profile that writes it again byte for
//! byte, and rebuild it from a profile.

use std::io::{self, Write};

use crate::Error;
use crate::recipe::{CodecLevel, ZstdProfile};

pub const MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

/// What the frame header says about how it was written.
#[derive(Debug, Clone, Copy)]
pub struct Header {
    pub pledged: bool,
    pub checksum: bool,
    pub dictionary: bool,
}

pub fn header(b: &[u8]) -> Option<Header> {
    if b.get(..4)? != MAGIC {
        return None;
    }
    let fhd = *b.get(4)?;
    if fhd & 0x08 != 0 {
        // Reserved bit.
        return None;
    }
    let fcs_flag = fhd >> 6;
    let single_segment = fhd & 0x20 != 0;
    Some(Header {
        pledged: fcs_flag != 0 || single_segment,
        checksum: fhd & 0x04 != 0,
        dictionary: fhd & 0x03 != 0,
    })
}

/// The length of the frame at the start of `b`, from its header and block headers.
pub fn frame_len(b: &[u8]) -> Result<usize, Error> {
    let fhd = *b.get(4).ok_or(Error::Truncated)?;
    let single_segment = fhd & 0x20 != 0;
    let dict_id = [0usize, 1, 2, 4][usize::from(fhd & 0x03)];
    let fcs = match fhd >> 6 {
        0 => usize::from(single_segment),
        1 => 2,
        2 => 4,
        _ => 8,
    };
    let mut pos = 5 + usize::from(!single_segment) + dict_id + fcs;
    loop {
        let h = b.get(pos..pos + 3).ok_or(Error::Truncated)?;
        let h = u32::from_le_bytes([h[0], h[1], h[2], 0]);
        let size = usize::try_from(h >> 3).map_err(|_| Error::TooLarge)?;
        let body = match (h >> 1) & 3 {
            0 | 2 => size,
            1 => 1,
            _ => return Err(Error::Zstd("reserved block type".into())),
        };
        pos = pos.saturating_add(3).saturating_add(body);
        if h & 1 != 0 {
            break;
        }
    }
    if fhd & 0x04 != 0 {
        pos = pos.saturating_add(4);
    }
    if pos > b.len() {
        return Err(Error::Truncated);
    }
    Ok(pos)
}

/// The frame at the start of `b`: its length and its content, at most `max_plain` bytes.
pub fn decode(b: &[u8], max_plain: u64) -> Result<(usize, Vec<u8>), Error> {
    let len = frame_len(b)?;
    let frame = b.get(..len).ok_or(Error::Truncated)?;
    let max = usize::try_from(max_plain).unwrap_or(usize::MAX);
    let plain = zstd_codec::Decoder::new()
        .decode_to_vec(frame, max)
        .map_err(|e| Error::Zstd(format!("{e:?}")))?;
    Ok((len, plain))
}

/// Profiles worth trying on a frame with this header, most likely first.
pub fn candidates(h: Header) -> Vec<ZstdProfile> {
    CodecLevel::ALL
        .into_iter()
        .map(|level| ZstdProfile::Codec {
            level,
            pledged: h.pledged,
            checksum: h.checksum,
        })
        .collect()
}

/// The first profile whose output for `plain` is `frame`.
pub fn find_profile(frame: &[u8], plain: &[u8]) -> Option<ZstdProfile> {
    let h = header(frame)?;
    if h.dictionary {
        return None;
    }
    candidates(h).into_iter().find(|p| {
        let mut check = crate::Compare::new(frame);
        encode(*p, plain, &mut check).is_ok() && check.done()
    })
}

/// Encode `plain` with `profile`, appending the frame to `out`.
pub fn rebuild(profile: ZstdProfile, plain: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    encode(profile, plain, out).map_err(|e| Error::Zstd(e.to_string()))
}

fn encode(profile: ZstdProfile, plain: &[u8], out: &mut dyn Write) -> io::Result<()> {
    match profile {
        ZstdProfile::Codec {
            level,
            pledged,
            checksum,
        } => {
            let size = pledged.then_some(plain.len() as u64);
            let encoder = zstd_codec::Encoder::new(level.level()).with_checksum(checksum);
            let mut w = zstd_codec::Writer::with_state(out, size, encoder);
            w.write_all(plain)?;
            w.finish()?;
            Ok(())
        }
    }
}
