//! Raw DEFLATE streams through preflate: plain text plus corrections, and back.

use std::io::Cursor;

use preflate_rs::{PreflateConfig, PreflateStreamProcessor, RecreateStreamProcessor};

use crate::Error;
use crate::recipe::DeflateChunk;

/// Room above a piece's plain text for the 32 KiB dictionary preflate keeps between
/// pieces.
const DICTIONARY_ROOM: usize = 1 << 20;

fn config(plain_text_limit: usize) -> PreflateConfig {
    PreflateConfig {
        // The caller bounds the input.
        compression_effort_limit: None,
        plain_text_limit,
        // Each piece is rebuilt and compared as it is analyzed: the recipe then needs no
        // rebuild of its own to be trusted.
        verify_compression: true,
        ..PreflateConfig::default()
    }
}

/// A DEFLATE stream decoded from the start of `b`.
pub struct Analyzed {
    pub chunks: Vec<DeflateChunk>,
    pub plain: Vec<u8>,
    /// Bytes of `b` the stream takes.
    pub len: usize,
}

/// Decode the DEFLATE stream at the start of `b` in pieces of at most `piece` bytes of
/// plain text, stopping at `max_plain` bytes in all.
pub fn analyze(b: &[u8], piece: usize, max_plain: u64) -> Result<Analyzed, Error> {
    let mut p = PreflateStreamProcessor::new(&config(piece));
    let mut chunks = Vec::new();
    let mut plain = Vec::new();
    let mut pos = 0usize;
    loop {
        let rest = b.get(pos..).ok_or(Error::Truncated)?;
        let r = p
            .decompress(rest)
            .map_err(|e| Error::Deflate(format!("{e:?}")))?;
        let text = p.plain_text().text();
        if r.compressed_size == 0 && text.is_empty() {
            return Err(Error::Deflate("no progress".into()));
        }
        plain.extend_from_slice(text);
        if plain.len() as u64 > max_plain {
            return Err(Error::TooLarge);
        }
        chunks.push(DeflateChunk {
            plain_len: text.len() as u64,
            corrections: r.corrections,
        });
        pos = pos.checked_add(r.compressed_size).ok_or(Error::Truncated)?;
        if p.is_done() {
            return Ok(Analyzed {
                chunks,
                plain,
                len: pos,
            });
        }
        p.shrink_to_dictionary();
    }
}

/// Rebuild the stream [`analyze`] decoded, appending it to `out`.
pub fn rebuild(chunks: &[DeflateChunk], plain: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    let largest = chunks.iter().map(|c| c.plain_len).max().unwrap_or(0);
    let largest = usize::try_from(largest).map_err(|_| Error::TooLarge)?;
    let mut r =
        RecreateStreamProcessor::with_config(config(largest.saturating_add(DICTIONARY_ROOM)));
    let mut rest = plain;
    for c in chunks {
        let n = usize::try_from(c.plain_len).map_err(|_| Error::TooLarge)?;
        if n > rest.len() {
            return Err(Error::Mismatch("deflate plain text is short"));
        }
        let (piece, tail) = rest.split_at(n);
        rest = tail;
        let (bytes, _) = r
            .recompress(&mut Cursor::new(piece), &c.corrections)
            .map_err(|e| Error::Deflate(format!("{e:?}")))?;
        out.extend_from_slice(&bytes);
    }
    if !rest.is_empty() {
        return Err(Error::Mismatch("deflate plain text is long"));
    }
    Ok(())
}
