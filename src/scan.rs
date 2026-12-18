//! Finding the compressed streams a file embeds and decomposing each one.

use crate::recipe::{Node, Recipe, VERSION};
use sha2::{Digest, Sha256};

use crate::{Decomposed, Error, Limits, deflate, layout, vmdk, zstd};

const GZIP: [u8; 3] = [0x1f, 0x8b, 0x08];
const ZIP_ENTRY: [u8; 4] = *b"PK\x03\x04";
const ZIP_DESCRIPTOR: [u8; 4] = *b"PK\x07\x08";
const AR: [u8; 8] = *b"!<arch>\n";
const XZ: [u8; 6] = [0xfd, b'7', b'z', b'X', b'Z', 0];
const BZIP2: [u8; 3] = *b"BZh";
const BZIP2_BLOCK: [u8; 6] = [0x31, 0x41, 0x59, 0x26, 0x53, 0x59];
const QCOW2: [u8; 4] = *b"QFI\xfb";
const PDF: [u8; 5] = *b"%PDF-";

/// A recognized stream, container or filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Gzip,
    /// A zlib stream, looked for only where a PDF object's stream starts.
    Zlib,
    ZipEntry,
    Zstd,
    Ar,
    Xz,
    Bzip2,
    Qcow2,
    Vmdk,
    /// A disk image with a GPT, whose filesystems' files were put in path order.
    Disk,
    Btrfs,
    Ext4,
}

/// Result of a scanner match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Decomposed,
    /// The scanner attempted decomposition and recorded the error.
    Failed(String),
    /// Recognized but unsupported or disabled by the build or scan settings.
    Unsupported,
}

/// A scan observation. Filesystems use zero offset and length.
#[derive(Debug, Clone)]
pub struct Stream {
    pub kind: Kind,
    /// Nesting depth, starting at zero for the input buffer.
    pub depth: u32,
    /// Where it starts in the buffer it was found in.
    pub offset: usize,
    /// Matched bytes, or zero for failed and unsupported candidates.
    pub len: usize,
    /// Decoded length, or the container length for ar and raw disks. The last
    /// filesystem entry for a disk carries the total bytes put in file order.
    pub plain: u64,
    pub outcome: Outcome,
}

/// Scan `input` recursively and check assembly against the original bytes.
/// Failed and unsupported candidates appear in [`Decomposed::streams`].
/// If assembly fails, preserve the entire input verbatim.
pub fn decompose(input: &[u8], limits: &Limits) -> Decomposed {
    let mut s = Scan {
        limits,
        leaves: Vec::new(),
        streams: Vec::new(),
        checked: Vec::new(),
    };
    let mut root = s.buf(input, 0);
    if !assembles(&root, &s.leaves, &s.checked, input) {
        // Each stream was checked alone, so this is a bug; keep the file whole.
        s.leaves.clear();
        s.checked.clear();
        root = s.raw(input);
    }
    Decomposed {
        recipe: Recipe {
            version: VERSION,
            root,
        },
        leaves: s.leaves,
        streams: s.streams,
        stream_bytes: s.checked.into_iter().map(|c| c.out).collect(),
    }
}

struct Scan<'l> {
    limits: &'l Limits,
    leaves: Vec<Vec<u8>>,
    streams: Vec<Stream>,
    /// Each encoder node, in the order they are made: children first.
    checked: Vec<Checked>,
}

/// What an encoder node was checked to write, and a digest of the content it encodes.
struct Checked {
    out: Vec<u8>,
    plain: [u8; 32],
}

fn digest(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// The encoder nodes in `node`.
pub(crate) fn encoders(node: &Node) -> usize {
    match node {
        Node::Inline(_) | Node::Leaf(_) => 0,
        Node::Concat(parts) => parts.iter().map(encoders).sum(),
        Node::Reorder { plain, .. } => encoders(plain),
        Node::Deflate { plain, .. }
        | Node::Zstd { plain, .. }
        | Node::ZstdReflate { plain, .. }
        | Node::Xz { plain, .. }
        | Node::Vmdk { plain, .. } => 1 + encoders(plain),
    }
}

/// Appends the bytes of `node`, each encoder node writing the bytes it was checked to
/// write, its content checked against the digest of the content it was checked with.
/// `first` is the index in `checked` of the first encoder node in `node`.
fn assemble(
    node: &Node,
    leaves: &[Vec<u8>],
    checked: &[Checked],
    first: usize,
    out: &mut Vec<u8>,
) -> bool {
    match node {
        Node::Inline(b) => out.extend_from_slice(b),
        Node::Leaf(i) => match leaves.get(*i as usize) {
            Some(l) => out.extend_from_slice(l),
            None => return false,
        },
        Node::Concat(parts) => {
            let mut k = first;
            for p in parts {
                if !assemble(p, leaves, checked, k, out) {
                    return false;
                }
                k += encoders(p);
            }
        }
        Node::Reorder { pieces, plain } => {
            let mut p = Vec::new();
            if !assemble(plain, leaves, checked, first, &mut p) {
                return false;
            }
            match layout::decode(pieces).and_then(|pc| layout::restore(&pc, &p)) {
                Some(back) => out.extend_from_slice(&back),
                None => return false,
            }
        }
        Node::Deflate { plain, .. }
        | Node::Zstd { plain, .. }
        | Node::ZstdReflate { plain, .. }
        | Node::Xz { plain, .. }
        | Node::Vmdk { plain, .. } => {
            let Some(c) = checked.get(first + encoders(plain)) else {
                return false;
            };
            let mut p = Vec::new();
            if !assemble(plain, leaves, checked, first, &mut p) || digest(&p) != c.plain {
                return false;
            }
            out.extend_from_slice(&c.out);
        }
    }
    true
}

/// Whether the recipe gives `input` back. Each encoder was checked to write its stream
/// from its content; what is left to check is that the recipe puts every stream and
/// every content together right, which needs no encoder to run again.
fn assembles(root: &Node, leaves: &[Vec<u8>], checked: &[Checked], input: &[u8]) -> bool {
    let mut out = Vec::with_capacity(input.len());
    assemble(root, leaves, checked, 0, &mut out) && encoders(root) == checked.len() && out == input
}

struct Found {
    node: Node,
    len: usize,
    plain: u64,
}

impl Scan<'_> {
    /// Records that an encoder node writes `out` from `plain`: call it once the node's
    /// content node is made.
    fn check(&mut self, out: &[u8], plain: &[u8]) {
        self.checked.push(Checked {
            out: out.to_vec(),
            plain: digest(plain),
        });
    }

    /// Bytes kept as they are.
    fn raw(&mut self, b: &[u8]) -> Node {
        if b.len() < self.limits.min_leaf {
            return Node::Inline(b.to_vec());
        }
        let i = u32::try_from(self.leaves.len()).unwrap_or(u32::MAX);
        self.leaves.push(b.to_vec());
        Node::Leaf(i)
    }

    /// Scan `b` for streams at aligned offsets and right after each stream found.
    fn buf(&mut self, b: &[u8], depth: u32) -> Node {
        if depth > self.limits.max_depth {
            return self.raw(b);
        }
        let align = self.limits.align.max(1);
        let zlib = if b.starts_with(&PDF) {
            pdf_streams(b)
        } else {
            Vec::new()
        };
        let mut zlib = zlib.into_iter().peekable();
        let mut parts = Vec::new();
        let mut gap = 0usize;
        let mut pos = 0usize;
        let mut exact = 0usize;
        while pos < b.len() {
            while zlib.next_if(|&z| z < pos).is_some() {}
            let zlib_here = zlib.peek() == Some(&pos);
            if (pos.is_multiple_of(align) || pos == exact || zlib_here)
                && let Some(f) = self.stream(b, pos, depth, zlib_here)
            {
                if gap < pos {
                    let n = self.raw(b.get(gap..pos).unwrap_or_default());
                    parts.push(n);
                }
                parts.push(f.node);
                pos = pos.saturating_add(f.len);
                gap = pos;
                exact = pos;
                continue;
            }
            let mut next = (pos / align).saturating_add(1).saturating_mul(align);
            if exact > pos {
                next = next.min(exact);
            }
            if let Some(&z) = zlib.peek()
                && z > pos
            {
                next = next.min(z);
            }
            pos = next;
        }
        if gap < b.len() {
            let n = self.raw(b.get(gap..).unwrap_or_default());
            parts.push(n);
        }
        match parts.len() {
            1 => parts.pop().unwrap_or(Node::Concat(Vec::new())),
            _ => Node::Concat(parts),
        }
    }

    fn note(&mut self, kind: Kind, depth: u32, offset: usize, outcome: Outcome) {
        self.streams.push(Stream {
            kind,
            depth,
            offset,
            len: 0,
            plain: 0,
            outcome,
        });
    }

    /// A stream starting at `b[pos..]`, decomposed and checked.
    fn stream(&mut self, b: &[u8], pos: usize, depth: u32, zlib: bool) -> Option<Found> {
        let at = b.get(pos..)?;
        let kind = if zlib && zlib_header(at) {
            Kind::Zlib
        } else if at.starts_with(&GZIP) {
            Kind::Gzip
        } else if at.starts_with(&ZIP_ENTRY) {
            Kind::ZipEntry
        } else if at.starts_with(&zstd::MAGIC) {
            Kind::Zstd
        } else if at.starts_with(&AR) {
            Kind::Ar
        } else if pos == 0 && vmdk::is_stream_optimized(at) {
            Kind::Vmdk
        } else if pos == 0 && at.get(512..520) == Some(b"EFI PART") {
            Kind::Disk
        } else if cfg!(feature = "liblzma") && self.limits.xz && at.starts_with(&XZ) {
            Kind::Xz
        } else {
            if at.starts_with(&XZ) {
                self.note(Kind::Xz, depth, pos, Outcome::Unsupported);
            } else if at.starts_with(&BZIP2)
                && at.get(3).is_some_and(|d| (b'1'..=b'9').contains(d))
                && at.get(4..10) == Some(&BZIP2_BLOCK)
            {
                self.note(Kind::Bzip2, depth, pos, Outcome::Unsupported);
            } else if pos == 0 && depth == 0 && at.starts_with(&QCOW2) {
                self.note(Kind::Qcow2, depth, pos, Outcome::Unsupported);
            }
            return None;
        };
        let (leaves, checked) = (self.leaves.len(), self.checked.len());
        let r = match kind {
            Kind::Gzip => self.gzip(at, depth),
            Kind::Zlib => self.zlib(at, depth),
            Kind::ZipEntry => self.zip_entry(at, depth),
            Kind::Zstd => self.zstd(at, depth),
            Kind::Ar => self.ar(at, depth),
            Kind::Vmdk => self.vmdk(at, depth),
            Kind::Disk => self.disk(at, depth),
            #[cfg(feature = "liblzma")]
            Kind::Xz => self.xz(at, depth),
            _ => return None,
        };
        // Each encoder was checked against the original bytes as the stream was
        // analyzed (preflate's verification, the profile search's full comparison), and
        // the recipe is checked against the file at the end: no stream is rebuilt here,
        // which would repeat the work of every stream nested in it.
        match r {
            Ok(f) => {
                self.streams.push(Stream {
                    kind,
                    depth,
                    offset: pos,
                    len: f.len,
                    plain: f.plain,
                    outcome: Outcome::Decomposed,
                });
                Some(f)
            }
            Err(e) => {
                self.leaves.truncate(leaves);
                self.checked.truncate(checked);
                self.note(kind, depth, pos, Outcome::Failed(e.to_string()));
                None
            }
        }
    }

    /// A raw DEFLATE stream at the start of `b`.
    fn deflate(&mut self, b: &[u8], depth: u32) -> Result<(Node, usize, u64), Error> {
        let a = deflate::analyze(b, self.limits.deflate_piece, self.limits.max_plain)?;
        let plain = self.buf(&a.plain, depth.saturating_add(1));
        self.check(b.get(..a.len).ok_or(Error::Truncated)?, &a.plain);
        let node = Node::Deflate {
            chunks: a.chunks,
            plain: Box::new(plain),
        };
        Ok((node, a.len, a.plain.len() as u64))
    }

    fn gzip(&mut self, b: &[u8], depth: u32) -> Result<Found, Error> {
        let flags = *b.get(3).ok_or(Error::Truncated)?;
        if flags & 0xe0 != 0 {
            return Err(Error::Mismatch("gzip reserved flags"));
        }
        let mut h = 10usize;
        if flags & 0x04 != 0 {
            let x = b.get(h..h.saturating_add(2)).ok_or(Error::Truncated)?;
            h = h.saturating_add(2 + usize::from(u16::from_le_bytes([x[0], x[1]])));
        }
        for bit in [0x08, 0x10] {
            if flags & bit != 0 {
                let rest = b.get(h..).ok_or(Error::Truncated)?;
                let z = rest.iter().position(|&c| c == 0).ok_or(Error::Truncated)?;
                h = h.saturating_add(z + 1);
            }
        }
        if flags & 0x02 != 0 {
            h = h.saturating_add(2);
        }
        let header = b.get(..h).ok_or(Error::Truncated)?;
        let (node, n, plain) = self.deflate(b.get(h..).ok_or(Error::Truncated)?, depth)?;
        let end = h.saturating_add(n);
        let trailer = b.get(end..end.saturating_add(8)).ok_or(Error::Truncated)?;
        if trailer.get(4..8) != Some(&(plain as u32).to_le_bytes()[..]) {
            return Err(Error::Mismatch("gzip size"));
        }
        Ok(Found {
            node: Node::Concat(vec![
                Node::Inline(header.to_vec()),
                node,
                Node::Inline(trailer.to_vec()),
            ]),
            len: end.saturating_add(8),
            plain,
        })
    }

    fn zlib(&mut self, b: &[u8], depth: u32) -> Result<Found, Error> {
        let (node, n, plain) = self.deflate(b.get(2..).ok_or(Error::Truncated)?, depth)?;
        let end = 2 + n;
        let adler = b.get(end..end + 4).ok_or(Error::Truncated)?;
        Ok(Found {
            node: Node::Concat(vec![
                Node::Inline(b.get(..2).unwrap_or_default().to_vec()),
                node,
                Node::Inline(adler.to_vec()),
            ]),
            len: end + 4,
            plain,
        })
    }

    fn zip_entry(&mut self, b: &[u8], depth: u32) -> Result<Found, Error> {
        let fixed = b.get(..30).ok_or(Error::Truncated)?;
        let u16at = |i: usize| u16::from_le_bytes([fixed[i], fixed[i + 1]]);
        let u32at =
            |i: usize| u32::from_le_bytes([fixed[i], fixed[i + 1], fixed[i + 2], fixed[i + 3]]);
        let flags = u16at(6);
        let method = u16at(8);
        let csize = u32at(18);
        let h = 30 + usize::from(u16at(26)) + usize::from(u16at(28));
        let header = b.get(..h).ok_or(Error::Truncated)?;
        if flags & 1 != 0 {
            return Err(Error::Mismatch("zip entry is encrypted"));
        }
        let descriptor = flags & 8 != 0;
        let (mut parts, mut end, plain) = match method {
            8 => {
                let (node, n, plain) = self.deflate(b.get(h..).ok_or(Error::Truncated)?, depth)?;
                if !descriptor && n as u64 != u64::from(csize) {
                    return Err(Error::Mismatch("zip entry size"));
                }
                (vec![Node::Inline(header.to_vec()), node], h + n, plain)
            }
            0 if !(descriptor && csize == 0) && csize != u32::MAX => {
                let n = usize::try_from(csize).map_err(|_| Error::TooLarge)?;
                let data = b.get(h..h.saturating_add(n)).ok_or(Error::Truncated)?;
                let node = self.buf(data, depth.saturating_add(1));
                (vec![Node::Inline(header.to_vec()), node], h + n, n as u64)
            }
            _ => return Err(Error::Mismatch("zip method")),
        };
        if descriptor {
            let rest = b.get(end..).ok_or(Error::Truncated)?;
            let n = if rest.starts_with(&ZIP_DESCRIPTOR) {
                16
            } else {
                12
            };
            let d = rest.get(..n).ok_or(Error::Truncated)?;
            parts.push(Node::Inline(d.to_vec()));
            end += n;
        }
        Ok(Found {
            node: Node::Concat(parts),
            len: end,
            plain,
        })
    }

    fn zstd(&mut self, b: &[u8], depth: u32) -> Result<Found, Error> {
        let (n, plain) = zstd::decode(b, self.limits.max_plain)?;
        let frame = b.get(..n).ok_or(Error::Truncated)?;
        let profile = zstd::find_profile(frame, &plain);
        #[cfg(feature = "reflate")]
        let corrections = match profile {
            Some(_) => None,
            // Checked: the corrections rebuild the frame.
            None => {
                Some(zstd_reflate::reflate(frame, &plain).map_err(|e| Error::Zstd(e.to_string()))?)
            }
        };
        #[cfg(not(feature = "reflate"))]
        let corrections: Option<Vec<u8>> = None;
        let node = Box::new(self.buf(&plain, depth.saturating_add(1)));
        let found = Found {
            node: match (profile, corrections) {
                (Some(profile), _) => Node::Zstd {
                    profile,
                    plain: node,
                },
                (None, Some(corrections)) => Node::ZstdReflate {
                    corrections,
                    plain: node,
                },
                (None, None) => return Err(Error::Zstd("no profile matches".into())),
            },
            len: n,
            plain: plain.len() as u64,
        };
        self.check(frame, &plain);
        Ok(found)
    }

    #[cfg(feature = "liblzma")]
    fn xz(&mut self, b: &[u8], depth: u32) -> Result<Found, Error> {
        let (n, plain) = crate::xz::decode(b, self.limits.max_plain)?;
        let stream = b.get(..n).ok_or(Error::Truncated)?;
        let profile =
            crate::xz::find_profile(stream, &plain).ok_or(Error::Xz("no preset matches".into()))?;
        let node = self.buf(&plain, depth.saturating_add(1));
        self.check(stream, &plain);
        Ok(Found {
            node: Node::Xz {
                profile,
                plain: Box::new(node),
            },
            len: n,
            plain: plain.len() as u64,
        })
    }

    /// `plain`, which holds pieces of a disk, with the data of the files of the disk's
    /// filesystems first, in path order, when it finds any.
    fn ordered(&mut self, plain: &[u8], map: Vec<(u64, u64, u64)>, depth: u32) -> Node {
        let disk = layout::Disk::new(plain, map);
        let Some((pieces, found)) = layout::order(&disk) else {
            return self.buf(plain, depth.saturating_add(1));
        };
        for (kind, n) in [(Kind::Btrfs, found.btrfs), (Kind::Ext4, found.ext4)] {
            for _ in 0..n {
                self.streams.push(Stream {
                    kind,
                    depth,
                    offset: 0,
                    len: 0,
                    plain: 0,
                    outcome: Outcome::Decomposed,
                });
            }
        }
        if let Some(s) = self
            .streams
            .iter_mut()
            .rev()
            .find(|s| matches!(s.kind, Kind::Btrfs | Kind::Ext4))
        {
            s.plain = found.bytes;
        }
        let arranged = layout::arrange(&pieces, plain);
        let node = self.buf(&arranged, depth.saturating_add(1));
        Node::Reorder {
            pieces: layout::encode(&pieces),
            plain: Box::new(node),
        }
    }

    /// A raw disk image with a GPT at the start of `b`, whole.
    fn disk(&mut self, b: &[u8], depth: u32) -> Result<Found, Error> {
        let node = self.ordered(b, vec![(0, 0, b.len() as u64)], depth);
        if !matches!(node, Node::Reorder { .. }) {
            return Err(Error::Mismatch("no filesystem read"));
        }
        Ok(Found {
            node,
            len: b.len(),
            plain: b.len() as u64,
        })
    }

    fn vmdk(&mut self, b: &[u8], depth: u32) -> Result<Found, Error> {
        let a = vmdk::analyze(b, self.limits.max_plain)?;
        let mut map = Vec::new();
        let mut at = 0u64;
        for r in &a.records {
            if let crate::recipe::VmdkRecord::Grain { lba, len } = r {
                map.push((lba.saturating_mul(512), at, u64::from(*len)));
                at += u64::from(*len);
            }
        }
        let node = self.ordered(&a.plain, map, depth);
        self.check(b.get(..a.len).ok_or(Error::Truncated)?, &a.plain);
        Ok(Found {
            node: Node::Vmdk {
                level: a.level,
                records: a.records,
                plain: Box::new(node),
            },
            len: a.len,
            plain: a.plain.len() as u64,
        })
    }

    fn ar(&mut self, b: &[u8], depth: u32) -> Result<Found, Error> {
        let mut parts = vec![Node::Inline(AR.to_vec())];
        let mut pos = AR.len();
        let mut members = 0u32;
        while let Some(hdr) = b.get(pos..pos.saturating_add(60)) {
            if hdr.get(58..60) != Some(b"`\n") {
                break;
            }
            let size = std::str::from_utf8(hdr.get(48..58).unwrap_or_default())
                .ok()
                .and_then(|s| s.trim_end().parse::<usize>().ok())
                .ok_or(Error::Mismatch("ar member size"))?;
            let start = pos + 60;
            let data = b
                .get(start..start.saturating_add(size))
                .ok_or(Error::Truncated)?;
            parts.push(Node::Inline(hdr.to_vec()));
            parts.push(self.buf(data, depth.saturating_add(1)));
            pos = start + size;
            if !size.is_multiple_of(2) && b.get(pos) == Some(&b'\n') {
                parts.push(Node::Inline(b"\n".to_vec()));
                pos += 1;
            }
            members += 1;
        }
        if members == 0 {
            return Err(Error::Mismatch("ar without members"));
        }
        Ok(Found {
            node: Node::Concat(parts),
            len: pos,
            plain: pos as u64,
        })
    }
}

/// A zlib header: DEFLATE with a window of at most 32 KiB, no preset dictionary, and
/// the check bits right.
fn zlib_header(b: &[u8]) -> bool {
    match b {
        [cmf, flg, ..] => {
            cmf & 0x0f == 8
                && cmf >> 4 <= 7
                && flg & 0x20 == 0
                && (u16::from(*cmf) * 256 + u16::from(*flg)) % 31 == 0
        }
        _ => false,
    }
}

/// Where the streams of a PDF's objects start: after the `stream` keyword and its end
/// of line.
fn pdf_streams(b: &[u8]) -> Vec<usize> {
    const KEY: &[u8] = b"stream";
    let mut v = Vec::new();
    let mut i = 0usize;
    while let Some(off) = b
        .get(i..)
        .and_then(|r| r.windows(KEY.len()).position(|w| w == KEY))
    {
        let end = i + off + KEY.len();
        match b.get(end..end + 2) {
            Some([b'\r', b'\n', ..]) => v.push(end + 2),
            Some([b'\n', ..]) => v.push(end + 1),
            _ => {}
        }
        i = end;
    }
    v
}

#[cfg(test)]
mod check_tests {
    use super::*;

    #[test]
    fn a_recipe_that_puts_a_stream_together_wrong_is_caught() {
        let plain: Vec<u8> = (0..200_000u32)
            .flat_map(|i| (i % 251).to_le_bytes())
            .collect();
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(6));
        std::io::Write::write_all(&mut e, &plain).unwrap_or_default();
        let input = e.finish().unwrap_or_default();
        let limits = Limits::default();
        let mut s = Scan {
            limits: &limits,
            leaves: Vec::new(),
            streams: Vec::new(),
            checked: Vec::new(),
        };
        let root = s.buf(&input, 0);
        assert_eq!(s.checked.len(), 1);
        assert!(assembles(&root, &s.leaves, &s.checked, &input));
        let mut leaves = s.leaves.clone();
        leaves[0][10] ^= 1;
        assert!(!assembles(&root, &leaves, &s.checked, &input));
        assert!(!assembles(&root, &s.leaves, &s.checked[..0], &input));
    }
}
