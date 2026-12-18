//! Split files into leaves for deduplication and a recipe for bit-exact reconstruction.
//!
//! [`decompose`] scans for embedded streams within [`Limits`]. It verifies encoder
//! output and preserves unmatched bytes verbatim. Optionally call [`prune`] once
//! to account for chunks your store already has.
//!
//! Save the serialized [`Recipe`] and the leaves in index order. Check
//! [`Recipe::version`] against [`recipe::VERSION`] before passing the root and leaves
//! to [`rebuild`]. Keep compatible encoders and verify the resulting bytes.

mod btrfs;
mod deflate;
mod ext4;
mod layout;
pub mod recipe;
mod scan;
mod vmdk;
#[cfg(feature = "liblzma")]
mod xz;
pub mod zlib;
mod zstd;

use std::fmt;
use std::io::{self, Write};

pub use recipe::{Node, Recipe};
pub use scan::{Kind, Outcome, Stream, decompose};

/// A decoding, encoding or recipe error.
#[derive(Debug)]
pub enum Error {
    Truncated,
    TooLarge,
    Deflate(String),
    Zstd(String),
    Xz(String),
    Mismatch(&'static str),
    BadLeaf(u32),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Truncated => write!(f, "truncated"),
            Error::TooLarge => write!(f, "over the size limit"),
            Error::Deflate(e) => write!(f, "deflate: {e}"),
            Error::Zstd(e) => write!(f, "zstd: {e}"),
            Error::Xz(e) => write!(f, "xz: {e}"),
            Error::Mismatch(e) => write!(f, "rebuild differs: {e}"),
            Error::BadLeaf(i) => write!(f, "no leaf {i}"),
        }
    }
}

impl std::error::Error for Error {}

/// Scanner settings. The input, decoded streams and recipe can coexist in memory.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Last depth to scan, inclusive. The input is at depth 0. Defaults to 6.
    pub max_depth: u32,
    /// Decoded bytes per stream or unfolded VMDK image. Defaults to 16 GiB.
    pub max_plain: u64,
    /// Plaintext limit passed to preflate per piece. Defaults to 64 MiB.
    pub deflate_piece: usize,
    /// Raw spans shorter than this many bytes stay inline. Defaults to 4096.
    pub min_leaf: usize,
    /// Scan at multiples of this byte count (default 512, minimum 1), after
    /// successful matches and at candidate PDF stream starts.
    pub align: usize,
    /// Scan xz streams when built with `liblzma`. Defaults to false because
    /// re-encoding can run at only a few MB/s.
    pub xz: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_depth: 6,
            max_plain: 16 << 30,
            deflate_piece: 64 << 20,
            min_leaf: 4096,
            align: 512,
            xz: false,
        }
    }
}

/// A file split into its recipe and the leaves the recipe refers to.
pub struct Decomposed {
    /// Instructions for reconstructing the file.
    pub recipe: Recipe,
    /// Byte strings indexed by [`Node::Leaf`].
    pub leaves: Vec<Vec<u8>>,
    /// Scan observations, including failures. Pruning leaves this report unchanged.
    pub streams: Vec<Stream>,
    /// The bytes of each encoder node of the recipe, children first.
    stream_bytes: Vec<Vec<u8>>,
}

/// Counts of decisions to keep streams whole, including nested decisions.
#[derive(Debug, Default, Clone, Copy)]
pub struct Pruned {
    /// Number of encoder nodes replaced by leaves.
    pub streams: u32,
    /// Sum of their original encoded lengths. Nested streams can overlap.
    pub bytes: u64,
}

/// Choose between storing each encoded stream whole and storing its decomposition.
///
/// `cost` estimates additional stored bytes for a proposed leaf. Children are
/// evaluated first. A tie favors the original bytes. The estimate includes
/// [`Node::overhead`] and excludes serialization overhead.
///
/// Call only once on an unmodified result of [`decompose`]. The returned value
/// lacks the original stream bytes needed for another pass.
pub fn prune(d: Decomposed, cost: &mut dyn FnMut(&[u8]) -> u64) -> (Decomposed, Pruned) {
    let mut p = Prune {
        old: &d.leaves,
        stream_bytes: &d.stream_bytes,
        leaves: Vec::new(),
        cost,
        pruned: Pruned::default(),
    };
    let (root, _) = p.node(&d.recipe.root, 0);
    let (leaves, pruned) = (p.leaves, p.pruned);
    (
        Decomposed {
            recipe: Recipe {
                version: d.recipe.version,
                root,
            },
            leaves,
            streams: d.streams,
            stream_bytes: Vec::new(),
        },
        pruned,
    )
}

struct Prune<'a> {
    old: &'a [Vec<u8>],
    stream_bytes: &'a [Vec<u8>],
    leaves: Vec<Vec<u8>>,
    cost: &'a mut dyn FnMut(&[u8]) -> u64,
    pruned: Pruned,
}

impl Prune<'_> {
    fn leaf(&mut self, b: &[u8]) -> Node {
        self.leaves.push(b.to_vec());
        Node::Leaf(u32::try_from(self.leaves.len() - 1).unwrap_or(u32::MAX))
    }

    /// `node` in its cheaper form, and what it costs. `first` is the index of its first
    /// encoder node.
    fn node(&mut self, node: &Node, first: usize) -> (Node, u64) {
        match node {
            Node::Inline(b) => (node.clone(), b.len() as u64),
            Node::Leaf(i) => {
                let b = self.old.get(*i as usize).map_or(&[][..], Vec::as_slice);
                let c = (self.cost)(b);
                (self.leaf(b), c)
            }
            Node::Concat(parts) => {
                let (mut out, mut total, mut k) = (Vec::with_capacity(parts.len()), 0, first);
                for part in parts {
                    let (n, c) = self.node(part, k);
                    k += scan::encoders(part);
                    out.push(n);
                    total += c;
                }
                (Node::Concat(out), total)
            }
            Node::Reorder { pieces, plain } => {
                let (inner, c) = self.node(plain, first);
                let n = Node::Reorder {
                    pieces: pieces.clone(),
                    plain: Box::new(inner),
                };
                (n, c + pieces.len() as u64)
            }
            Node::Deflate { plain, .. }
            | Node::Zstd { plain, .. }
            | Node::ZstdReflate { plain, .. }
            | Node::Xz { plain, .. }
            | Node::Vmdk { plain, .. } => {
                let mine = first + scan::encoders(plain);
                let leaves = self.leaves.len();
                let (inner, c) = self.node(plain, first);
                let own = node.overhead() - plain.overhead();
                let decomposed = c + own;
                let bytes = self.stream_bytes.get(mine).map_or(&[][..], Vec::as_slice);
                let raw = (self.cost)(bytes);
                if raw <= decomposed {
                    self.leaves.truncate(leaves);
                    self.pruned.streams += 1;
                    self.pruned.bytes += bytes.len() as u64;
                    return (self.leaf(bytes), raw);
                }
                let n = match node {
                    Node::Deflate { chunks, .. } => Node::Deflate {
                        chunks: chunks.clone(),
                        plain: Box::new(inner),
                    },
                    Node::Zstd { profile, .. } => Node::Zstd {
                        profile: *profile,
                        plain: Box::new(inner),
                    },
                    Node::ZstdReflate { corrections, .. } => Node::ZstdReflate {
                        corrections: corrections.clone(),
                        plain: Box::new(inner),
                    },
                    Node::Xz { profile, .. } => Node::Xz {
                        profile: *profile,
                        plain: Box::new(inner),
                    },
                    Node::Vmdk { level, records, .. } => Node::Vmdk {
                        level: *level,
                        records: records.clone(),
                        plain: Box::new(inner),
                    },
                    other => other.clone(),
                };
                (n, decomposed)
            }
        }
    }
}

/// Append the bytes described by `node` to `out` using the original leaf order.
///
/// Check [`recipe::VERSION`] before calling. Encoder nodes need their corresponding
/// features and compatible encoder output. Errors can leave partial output.
/// Success alone does not verify the reconstructed bytes.
pub fn rebuild(node: &Node, leaves: &[Vec<u8>], out: &mut Vec<u8>) -> Result<(), Error> {
    match node {
        Node::Inline(b) => out.extend_from_slice(b),
        Node::Leaf(i) => {
            let leaf = leaves
                .get(usize::try_from(*i).map_err(|_| Error::BadLeaf(*i))?)
                .ok_or(Error::BadLeaf(*i))?;
            out.extend_from_slice(leaf);
        }
        Node::Concat(parts) => {
            for p in parts {
                rebuild(p, leaves, out)?;
            }
        }
        Node::Reorder { pieces, plain } => {
            let mut p = Vec::new();
            rebuild(plain, leaves, &mut p)?;
            let pieces = layout::decode(pieces).ok_or(Error::Mismatch("reorder pieces"))?;
            let back = layout::restore(&pieces, &p).ok_or(Error::Mismatch("reorder pieces"))?;
            out.extend_from_slice(&back);
        }
        Node::Deflate { chunks, plain } => {
            let mut p = Vec::new();
            rebuild(plain, leaves, &mut p)?;
            deflate::rebuild(chunks, &p, out)?;
        }
        Node::Zstd { profile, plain } => {
            let mut p = Vec::new();
            rebuild(plain, leaves, &mut p)?;
            zstd::rebuild(*profile, &p, out)?;
        }
        Node::ZstdReflate { corrections, plain } => {
            let mut p = Vec::new();
            rebuild(plain, leaves, &mut p)?;
            #[cfg(feature = "reflate")]
            zstd_reflate::inflate(corrections, &p, out).map_err(|e| Error::Zstd(e.to_string()))?;
            #[cfg(not(feature = "reflate"))]
            {
                let _ = corrections;
                return Err(Error::Zstd("built without zstd-reflate".into()));
            }
        }
        Node::Vmdk {
            level,
            records,
            plain,
        } => {
            let mut p = Vec::new();
            rebuild(plain, leaves, &mut p)?;
            vmdk::rebuild(*level, records, &p, out)?;
        }
        Node::Xz { profile, plain } => {
            let mut p = Vec::new();
            rebuild(plain, leaves, &mut p)?;
            #[cfg(feature = "liblzma")]
            xz::rebuild(*profile, &p, out)?;
            #[cfg(not(feature = "liblzma"))]
            {
                let _ = profile;
                return Err(Error::Xz("built without liblzma".into()));
            }
        }
    }
    Ok(())
}

/// A sink that fails at the first byte differing from `want`, so a wrong encoder
/// profile costs about one block rather than the whole stream.
struct Compare<'a> {
    want: &'a [u8],
    pos: usize,
}

impl<'a> Compare<'a> {
    fn new(want: &'a [u8]) -> Self {
        Self { want, pos: 0 }
    }

    /// Everything wanted was written.
    fn done(&self) -> bool {
        self.pos == self.want.len()
    }
}

impl Write for Compare<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let end = self.pos.saturating_add(b.len());
        if self.want.get(self.pos..end) != Some(b) {
            return Err(io::Error::other("differs"));
        }
        self.pos = end;
        Ok(b.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
