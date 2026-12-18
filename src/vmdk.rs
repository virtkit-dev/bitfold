//! Stream-optimized VMDK images: grains of the disk, each compressed alone with zlib and
//! preceded by a marker, and metadata (grain tables, directory, footer) in between.
//! A grain decomposes when zlib at the image's level writes its bytes again: its
//! content joins the image's plain text, which is the image's grains in file order.

use std::io::Read;

use crate::Error;
use crate::recipe::VmdkRecord;

pub const MAGIC: [u8; 4] = *b"KDMV";
const SECTOR: usize = 512;
/// Header flags: grains are compressed, and markers precede them.
const COMPRESSED: u32 = 1 << 16;
const MARKERS: u32 = 1 << 17;
const DEFLATE: u16 = 1;
/// A metadata marker's type for the end of the stream.
const END_OF_STREAM: u32 = 0;

/// The image at the start of `b`, as stream-optimized VMDK writes it.
pub struct Analyzed {
    /// zlib's level, as the grains' zlib headers give it.
    pub level: i32,
    pub records: Vec<VmdkRecord>,
    pub plain: Vec<u8>,
    /// Bytes of `b` the image takes.
    pub len: usize,
}

fn u32le(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64le(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// Whether `b` starts with the header of a stream-optimized image.
pub fn is_stream_optimized(b: &[u8]) -> bool {
    b.starts_with(&MAGIC)
        && u32le(b, 4) == Some(3)
        && u32le(b, 8).is_some_and(|f| f & (COMPRESSED | MARKERS) == COMPRESSED | MARKERS)
        && b.get(77..79) == Some(&DEFLATE.to_le_bytes()[..])
}

/// The zlib levels a stream's header allows: its FLEVEL field tells the levels 0 and 1,
/// 2 to 5, 6, and 7 to 9 apart.
fn levels(flg: u8) -> &'static [i32] {
    match flg >> 6 {
        0 => &[1, 0],
        1 => &[2, 3, 4, 5],
        2 => &[6],
        _ => &[9, 7, 8],
    }
}

/// `plain` compressed by zlib at `level`, as `compress2` writes it.
pub fn compress(plain: &[u8], level: i32) -> Result<Vec<u8>, Error> {
    crate::zlib::compress(plain, level).ok_or(Error::Mismatch("zlib level"))
}

fn inflate(data: &[u8], max: usize) -> Result<Vec<u8>, Error> {
    let mut plain = Vec::new();
    flate2::read::ZlibDecoder::new(data)
        .take(max as u64 + 1)
        .read_to_end(&mut plain)
        .map_err(|e| Error::Deflate(e.to_string()))?;
    if plain.len() > max {
        return Err(Error::TooLarge);
    }
    Ok(plain)
}

/// Decode the image at the start of `b`, checking each grain against zlib at the
/// image's level; grains zlib does not write again stay bytes in the records.
pub fn analyze(b: &[u8], max_plain: u64) -> Result<Analyzed, Error> {
    if !is_stream_optimized(b) {
        return Err(Error::Mismatch("not a stream-optimized VMDK"));
    }
    let grain_sectors = u64le(b, 20).ok_or(Error::Truncated)?;
    let overhead = u64le(b, 64).ok_or(Error::Truncated)?;
    let grain = usize::try_from(grain_sectors.saturating_mul(SECTOR as u64))
        .map_err(|_| Error::TooLarge)?;
    let start =
        usize::try_from(overhead.saturating_mul(SECTOR as u64)).map_err(|_| Error::TooLarge)?;
    if grain == 0 || start < SECTOR {
        return Err(Error::Mismatch("vmdk header"));
    }
    let mut records = vec![VmdkRecord::Bytes(
        b.get(..start).ok_or(Error::Truncated)?.to_vec(),
    )];
    let mut plain = Vec::new();
    let mut lvl = None;
    let mut pos = start;
    loop {
        let lba = u64le(b, pos).ok_or(Error::Truncated)?;
        let size = u32le(b, pos + 8).ok_or(Error::Truncated)?;
        if size == 0 {
            // A metadata marker: its sector, then `lba` sectors of metadata.
            let kind = u32le(b, pos + 12).ok_or(Error::Truncated)?;
            let n = usize::try_from(lba)
                .ok()
                .and_then(|s| s.checked_add(1)?.checked_mul(SECTOR))
                .ok_or(Error::TooLarge)?;
            let end = pos.checked_add(n).ok_or(Error::TooLarge)?;
            push_bytes(&mut records, b.get(pos..end).ok_or(Error::Truncated)?);
            pos = end;
            if kind == END_OF_STREAM {
                break;
            }
            continue;
        }
        let size = size as usize;
        let data_end = pos.checked_add(12 + size).ok_or(Error::TooLarge)?;
        let end = data_end.div_ceil(SECTOR).saturating_mul(SECTOR);
        let whole = b.get(pos..end).ok_or(Error::Truncated)?;
        let data = whole.get(12..12 + size).ok_or(Error::Truncated)?;
        let padded = whole
            .get(12 + size..)
            .is_some_and(|p| p.iter().all(|&x| x == 0));
        let decoded = if padded {
            inflate(data, grain).ok().filter(|p| match lvl {
                Some(l) => compress(p, l).is_ok_and(|c| c == data),
                // The first grain that decodes settles the image's level.
                None => {
                    let flg = data.get(1).copied().unwrap_or(0);
                    lvl = levels(flg)
                        .iter()
                        .copied()
                        .find(|&l| compress(p, l).is_ok_and(|c| c == data));
                    lvl.is_some()
                }
            })
        } else {
            None
        };
        match decoded {
            Some(p) => {
                if (plain.len() + p.len()) as u64 > max_plain {
                    return Err(Error::TooLarge);
                }
                records.push(VmdkRecord::Grain {
                    lba,
                    len: p.len() as u32,
                });
                plain.extend_from_slice(&p);
            }
            None => push_bytes(&mut records, whole),
        }
        pos = end;
    }
    Ok(Analyzed {
        level: lvl.unwrap_or(6),
        records,
        plain,
        len: pos,
    })
}

fn push_bytes(records: &mut Vec<VmdkRecord>, b: &[u8]) {
    if let Some(VmdkRecord::Bytes(last)) = records.last_mut() {
        last.extend_from_slice(b);
    } else {
        records.push(VmdkRecord::Bytes(b.to_vec()));
    }
}

/// Rebuild the image [`analyze`] decoded, appending it to `out`.
pub fn rebuild(
    level: i32,
    records: &[VmdkRecord],
    plain: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    let mut rest = plain;
    for r in records {
        match r {
            VmdkRecord::Bytes(b) => out.extend_from_slice(b),
            VmdkRecord::Grain { lba, len } => {
                let n = *len as usize;
                if n > rest.len() {
                    return Err(Error::Mismatch("vmdk plain text is short"));
                }
                let (g, tail) = rest.split_at(n);
                rest = tail;
                let data = compress(g, level)?;
                let size = u32::try_from(data.len()).map_err(|_| Error::TooLarge)?;
                out.extend_from_slice(&lba.to_le_bytes());
                out.extend_from_slice(&size.to_le_bytes());
                out.extend_from_slice(&data);
                let used = 12 + data.len();
                out.resize(out.len() + used.next_multiple_of(SECTOR) - used, 0);
            }
        }
    }
    if !rest.is_empty() {
        return Err(Error::Mismatch("vmdk plain text is long"));
    }
    Ok(())
}
