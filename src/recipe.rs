//! The recipe: how a file's bytes are rebuilt from leaves (byte strings a chunk store
//! keeps and deduplicates) and the parameters of the encoders that produced its
//! compressed streams.

use serde::{Deserialize, Serialize};

/// Bumped on any change to the node types or to what an encoder profile produces.
pub const VERSION: u32 = 5;

/// Versioned reconstruction instructions. Store the indexed leaves separately.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recipe {
    /// Compare with [`VERSION`] before rebuilding.
    pub version: u32,
    /// Rebuild this node to recover the entire file.
    pub root: Node,
}

/// One operation in a reconstruction tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Node {
    /// Bytes kept in the recipe itself: headers, trailers, gaps too short to chunk.
    Inline(#[serde(with = "serde_bytes")] Vec<u8>),
    /// A leaf the store keeps, by its index in the decomposition's leaves.
    Leaf(u32),
    /// Concatenate the outputs of the children in order.
    Concat(Vec<Node>),
    /// A raw DEFLATE stream rebuilt from `plain` and preflate's corrections.
    Deflate {
        chunks: Vec<DeflateChunk>,
        plain: Box<Node>,
    },
    /// One zstd frame rebuilt by encoding `plain` again with `profile`.
    Zstd {
        profile: ZstdProfile,
        plain: Box<Node>,
    },
    /// Apply zstd-reflate corrections to `plain`. Requires the `reflate` feature.
    ZstdReflate {
        #[serde(with = "serde_bytes")]
        corrections: Vec<u8>,
        plain: Box<Node>,
    },
    /// One xz stream rebuilt by encoding `plain` again with liblzma.
    Xz {
        profile: XzProfile,
        plain: Box<Node>,
    },
    /// Restore disk order. For each piece in `plain`, `pieces` encodes its output
    /// offset and length. The pieces cover the output exactly once.
    Reorder {
        #[serde(with = "serde_bytes")]
        pieces: Vec<u8>,
        plain: Box<Node>,
    },
    /// A stream-optimized VMDK image: its grains compressed again from `plain` by zlib
    /// at `level`, between the bytes of its header and metadata.
    Vmdk {
        level: i32,
        records: Vec<VmdkRecord>,
        plain: Box<Node>,
    },
}

/// One record in a stream-optimized VMDK image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VmdkRecord {
    /// Header, metadata, and grains zlib does not write again.
    Bytes(#[serde(with = "serde_bytes")] Vec<u8>),
    /// A grain whose marker names sector `lba`, compressed from the next `len` bytes of
    /// the image's plain text.
    Grain { lba: u64, len: u32 },
}

/// The liblzma settings that reproduce an xz stream. Checked against liblzma 5.8.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct XzProfile {
    pub preset: u32,
    pub extreme: bool,
    /// Use liblzma's multithreaded encoder with one thread and default block size.
    pub multithreaded: bool,
    /// The check ID of the stream header.
    pub check: u8,
}

/// Preflate processes a stream in pieces of bounded plain text; each piece carries
/// the corrections that rebuild its share of the compressed bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeflateChunk {
    pub plain_len: u64,
    #[serde(with = "serde_bytes")]
    pub corrections: Vec<u8>,
}

/// An encoder and the settings that make it reproduce a frame byte for byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ZstdProfile {
    /// Use the pinned `zstd-codec` encoder.
    Codec {
        level: CodecLevel,
        pledged: bool,
        checksum: bool,
    },
}

/// Levels available for direct `zstd-codec` profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CodecLevel {
    FastDecode,
    Fast,
    Better,
    Best,
}

impl CodecLevel {
    /// Levels in profile search order.
    pub const ALL: [CodecLevel; 4] = [
        CodecLevel::Fast,
        CodecLevel::FastDecode,
        CodecLevel::Better,
        CodecLevel::Best,
    ];

    /// Convert to the encoder's level type.
    pub fn level(self) -> zstd_codec::Level {
        match self {
            CodecLevel::FastDecode => zstd_codec::Level::FastDecode,
            CodecLevel::Fast => zstd_codec::Level::Fast,
            CodecLevel::Better => zstd_codec::Level::Better,
            CodecLevel::Best => zstd_codec::Level::Best,
        }
    }
}

impl Recipe {
    /// Encode as MessagePack. Returns an empty vector on serialization failure.
    pub fn to_bytes(&self) -> Vec<u8> {
        // Serializing plain data to a Vec cannot fail.
        rmp_serde::to_vec(self).unwrap_or_default()
    }

    /// Decode MessagePack without checking [`VERSION`] or validating leaf indices.
    pub fn from_bytes(b: &[u8]) -> Result<Recipe, rmp_serde::decode::Error> {
        rmp_serde::from_slice(b)
    }
}

impl Node {
    /// Estimate bytes for inline data, corrections, reorder maps and VMDK
    /// records. For the serialized size, use [`Recipe::to_bytes`].
    pub fn overhead(&self) -> u64 {
        match self {
            Node::Inline(b) => b.len() as u64,
            Node::Leaf(_) => 0,
            Node::Concat(parts) => parts.iter().map(Node::overhead).sum(),
            Node::Deflate { chunks, plain } => {
                chunks
                    .iter()
                    .map(|c| c.corrections.len() as u64)
                    .sum::<u64>()
                    + plain.overhead()
            }
            Node::ZstdReflate { corrections, plain } => corrections.len() as u64 + plain.overhead(),
            Node::Reorder { pieces, plain } => pieces.len() as u64 + plain.overhead(),
            Node::Vmdk { records, plain, .. } => {
                records
                    .iter()
                    .map(|r| match r {
                        VmdkRecord::Bytes(b) => b.len() as u64,
                        VmdkRecord::Grain { .. } => 12,
                    })
                    .sum::<u64>()
                    + plain.overhead()
            }
            Node::Zstd { plain, .. } | Node::Xz { plain, .. } => plain.overhead(),
        }
    }
}
