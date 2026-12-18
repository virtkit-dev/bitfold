//! btrfs on one device: where the data of each regular file lies, files by path.
//!
//! Only what a single device holds plainly is mapped: SINGLE and DUP chunks (DUP's
//! first copy), uncompressed, unencrypted regular extents. Inline and preallocated
//! extents, holes, metadata and free space stay where the disk has them.

/// Reads `len` bytes of the device at `off`; `None` past its end.
pub type Read<'a> = dyn Fn(u64, usize) -> Option<Vec<u8>> + 'a;

const SUPER: u64 = 0x10000;
const MAGIC: &[u8; 8] = b"_BHRfS_M";
const HEADER: usize = 0x65;
const ITEM: usize = 25;
const KEY_PTR: usize = 33;
const MAX_LEVEL: u8 = 7;

const INODE_ITEM: u8 = 1;
const INODE_REF: u8 = 12;
const EXTENT_DATA: u8 = 108;
const ROOT_ITEM: u8 = 132;
const CHUNK_ITEM: u8 = 228;
const FS_TREE: u64 = 5;
const FIRST_FREE: u64 = 256;
const LAST_FREE: u64 = u64::MAX - 256;

const RAID: u64 = 8 | 16 | 64 | 128 | 256 | 512 | 1024;
const REG: u8 = 1;
const S_IFMT: u32 = 0o170000;
const S_IFREG: u32 = 0o100000;

fn u16le(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}
fn u32le(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
fn u64le(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// Whether the device holds a btrfs superblock.
pub fn is_btrfs(read: &Read) -> bool {
    read(SUPER + 0x40, 8).is_some_and(|m| m == MAGIC)
}

#[derive(Clone, Copy)]
struct Chunk {
    logical: u64,
    len: u64,
    phys: u64,
}

#[derive(Clone, Copy)]
struct Key {
    objectid: u64,
    kind: u8,
    offset: u64,
}

fn key(b: &[u8], at: usize) -> Option<Key> {
    Some(Key {
        objectid: u64le(b, at)?,
        kind: *b.get(at + 8)?,
        offset: u64le(b, at + 9)?,
    })
}

struct Fs<'a, 'r> {
    read: &'a Read<'r>,
    chunks: Vec<Chunk>,
    nodesize: usize,
    fsid: Vec<u8>,
}

impl Fs<'_, '_> {
    /// The device offset of `logical`, and the bytes its chunk has from there.
    fn map(&self, logical: u64) -> Option<(u64, u64)> {
        let i = self.chunks.partition_point(|c| c.logical <= logical);
        let c = self.chunks.get(i.checked_sub(1)?)?;
        let within = logical - c.logical;
        (within < c.len).then(|| (c.phys + within, c.len - within))
    }

    fn node(&self, logical: u64) -> Option<Vec<u8>> {
        let (phys, left) = self.map(logical)?;
        if left < self.nodesize as u64 {
            return None;
        }
        let b = (self.read)(phys, self.nodesize)?;
        (b.get(0x20..0x30) == Some(&self.fsid[..]) && u64le(&b, 0x30) == Some(logical)).then_some(b)
    }

    /// Calls `f` with each item of the tree rooted at `logical`, in key order.
    fn walk(&self, logical: u64, f: &mut dyn FnMut(Key, &[u8])) -> Option<()> {
        self.walk_at(logical, MAX_LEVEL, f)
    }

    fn walk_at(&self, logical: u64, max: u8, f: &mut dyn FnMut(Key, &[u8])) -> Option<()> {
        let b = self.node(logical)?;
        let n = u32le(&b, 0x60)? as usize;
        let level = *b.get(0x64)?;
        if level > max {
            return None;
        }
        if level == 0 {
            for i in 0..n {
                let at = HEADER + i * ITEM;
                let k = key(&b, at)?;
                let off = u32le(&b, at + 17)? as usize;
                let size = u32le(&b, at + 21)? as usize;
                let data = b.get(HEADER + off..HEADER + off + size)?;
                f(k, data);
            }
        } else {
            for i in 0..n {
                let ptr = u64le(&b, HEADER + i * KEY_PTR + 17)?;
                self.walk_at(ptr, level - 1, f)?;
            }
        }
        Some(())
    }
}

/// The chunk a chunk item describes, if one device's offsets map it plainly.
fn chunk(logical: u64, c: &[u8]) -> Option<(Chunk, usize)> {
    let len = u64le(c, 0)?;
    let kind = u64le(c, 24)?;
    let stripes = usize::from(u16le(c, 44)?);
    let size = 48 + 32 * stripes;
    if stripes == 0 || kind & RAID != 0 {
        return Some((
            Chunk {
                logical,
                len: 0,
                phys: 0,
            },
            size,
        ));
    }
    let phys = u64le(c, 48 + 8)?;
    Some((Chunk { logical, len, phys }, size))
}

/// One regular file: the subvolume and path it sorts by, and its data's device ranges
/// in file order.
struct File {
    order: (u64, Vec<u8>),
    ranges: Vec<(u64, u64)>,
}

/// The device ranges holding the data of regular files, files by subvolume and path,
/// each file's ranges in file order. `None` when the device is not a btrfs this reads.
pub fn file_ranges(read: &Read) -> Option<(Vec<(u64, u64)>, u64)> {
    let sb = read(SUPER, 4096)?;
    if sb.get(0x40..0x48) != Some(MAGIC) || u64le(&sb, 0x88)? != 1 {
        return None;
    }
    let nodesize = u32le(&sb, 0x94)? as usize;
    if !(4096..=65536).contains(&nodesize) {
        return None;
    }
    let mut fs = Fs {
        read,
        chunks: Vec::new(),
        nodesize,
        fsid: sb.get(0x20..0x30)?.to_vec(),
    };
    // The system chunks the superblock carries map the chunk tree.
    let sys_len = u32le(&sb, 0xa0)? as usize;
    let sys = sb.get(0x32b..0x32b + sys_len.min(2048))?;
    let mut pos = 0;
    while pos + 17 <= sys.len() {
        let k = key(sys, pos)?;
        let (c, size) = chunk(k.offset, sys.get(pos + 17..)?)?;
        fs.chunks.push(c);
        pos += 17 + size;
    }
    fs.chunks.sort_by_key(|c| c.logical);
    let mut chunks = Vec::new();
    fs.walk(u64le(&sb, 0x58)?, &mut |k, d| {
        if k.kind == CHUNK_ITEM
            && let Some((c, _)) = chunk(k.offset, d)
        {
            chunks.push(c);
        }
    })?;
    chunks.sort_by_key(|c| c.logical);
    chunks.dedup_by_key(|c| c.logical);
    fs.chunks = chunks;

    let mut roots = Vec::new();
    fs.walk(u64le(&sb, 0x50)?, &mut |k, d| {
        if k.kind == ROOT_ITEM
            && (k.objectid == FS_TREE || (FIRST_FREE..=LAST_FREE).contains(&k.objectid))
            && let (Some(dir), Some(bytenr)) = (u64le(d, 168), u64le(d, 176))
        {
            roots.push((k.objectid, dir, bytenr));
        }
    })?;
    // Snapshots of one subvolume have one item per transaction; the last is current.
    roots.sort_by_key(|r| r.0);
    roots.dedup_by_key(|r| r.0);

    let mut files = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (id, dir, bytenr) in roots {
        if !seen.insert(bytenr) {
            continue;
        }
        subvolume(&fs, id, dir, bytenr, &mut files);
    }
    files.sort_by(|a, b| a.order.cmp(&b.order));
    let n = files.len() as u64;
    let ranges = files.into_iter().flat_map(|f| f.ranges).collect();
    Some((ranges, n))
}

fn subvolume(fs: &Fs, id: u64, root_dir: u64, bytenr: u64, files: &mut Vec<File>) {
    use std::collections::HashMap;
    let mut regular = std::collections::HashSet::new();
    let mut parent: HashMap<u64, (u64, Vec<u8>)> = HashMap::new();
    let mut extents: HashMap<u64, Vec<(u64, u64, u64)>> = HashMap::new();
    let walked = fs.walk(bytenr, &mut |k, d| match k.kind {
        INODE_ITEM => {
            if u32le(d, 52).is_some_and(|m| m & S_IFMT == S_IFREG) {
                regular.insert(k.objectid);
            }
        }
        INODE_REF => {
            if let Some(len) = u16le(d, 8)
                && let Some(name) = d.get(10..10 + usize::from(len))
            {
                let e = parent
                    .entry(k.objectid)
                    .or_insert_with(|| (k.offset, name.to_vec()));
                // Of a hard link's names, the least.
                if (k.offset, name) < (e.0, &e.1[..]) {
                    *e = (k.offset, name.to_vec());
                }
            }
        }
        EXTENT_DATA => {
            let (Some(&kind), Some(&compression), Some(&encryption)) =
                (d.get(20), d.get(16), d.get(17))
            else {
                return;
            };
            if kind != REG || compression != 0 || encryption != 0 {
                return;
            }
            if let (Some(disk), Some(offset), Some(len)) =
                (u64le(d, 21), u64le(d, 37), u64le(d, 45))
                && disk != 0
                && len != 0
            {
                extents.entry(k.objectid).or_default().push((
                    k.offset,
                    disk.saturating_add(offset),
                    len,
                ));
            }
        }
        _ => {}
    });
    if walked.is_none() {
        return;
    }
    let path = |mut ino: u64| -> Option<Vec<u8>> {
        let mut names = Vec::new();
        while ino != root_dir {
            let (p, name) = parent.get(&ino)?;
            names.push(name.clone());
            if names.len() > 4096 {
                return None;
            }
            ino = *p;
        }
        names.reverse();
        Some(names.join(&b'/'))
    };
    for (ino, mut ex) in extents {
        if !regular.contains(&ino) {
            continue;
        }
        let Some(p) = path(ino) else { continue };
        ex.sort_by_key(|e| e.0);
        let ranges = ex
            .into_iter()
            .filter_map(|(_, logical, len)| {
                let (phys, left) = fs.map(logical)?;
                (len <= left).then_some((phys, len))
            })
            .collect();
        files.push(File {
            order: (id, p),
            ranges,
        });
    }
}
