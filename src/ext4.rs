//! ext4: where the data of each regular file lies, files by path.
//!
//! Files mapped with extents only; files mapped by blocks (ext2/3 style), inline data
//! and uninitialized extents stay where the disk has them.

/// Reads `len` bytes of the volume at `off`; `None` past its end.
pub type Read<'a> = dyn Fn(u64, usize) -> Option<Vec<u8>> + 'a;

const MAGIC: u16 = 0xef53;
const EXTENT_MAGIC: u16 = 0xf30a;
const ROOT: u32 = 2;
const INCOMPAT_FILETYPE: u32 = 0x2;
const INCOMPAT_64BIT: u32 = 0x80;
const EXTENTS_FL: u32 = 0x80000;
const S_IFMT: u16 = 0o170000;
const S_IFREG: u16 = 0o100000;
const S_IFDIR: u16 = 0o040000;
const MAX_FILES: usize = 1 << 22;
const MAX_DEPTH: u32 = 64;

fn u16le(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}
fn u32le(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Whether the volume holds an ext2/3/4 superblock.
pub fn is_ext4(read: &Read) -> bool {
    read(1024 + 56, 2).is_some_and(|m| m == MAGIC.to_le_bytes())
}

struct Fs<'a, 'r> {
    read: &'a Read<'r>,
    block: u64,
    inodes_per_group: u32,
    inode_size: usize,
    desc_size: usize,
    gdt: u64,
}

impl Fs<'_, '_> {
    fn inode(&self, ino: u32) -> Option<Vec<u8>> {
        let i = ino.checked_sub(1)?;
        let (group, index) = (i / self.inodes_per_group, i % self.inodes_per_group);
        let d = (self.read)(
            self.gdt * self.block + u64::from(group) * self.desc_size as u64,
            self.desc_size,
        )?;
        let mut table = u64::from(u32le(&d, 8)?);
        if self.desc_size >= 64 {
            table |= u64::from(u32le(&d, 0x28)?) << 32;
        }
        (self.read)(
            table * self.block + u64::from(index) * self.inode_size as u64,
            self.inode_size,
        )
    }

    /// The (volume offset, length) ranges of an inode's data, in file order.
    fn extents(&self, inode: &[u8]) -> Option<Vec<(u64, u64)>> {
        if u32le(inode, 0x20)? & EXTENTS_FL == 0 {
            return None;
        }
        let mut out = Vec::new();
        self.node(inode.get(0x28..0x28 + 60)?, 5, &mut out)?;
        out.sort_by_key(|e| e.0);
        Some(out.into_iter().map(|e| (e.1, e.2)).collect())
    }

    fn node(&self, b: &[u8], depth: u16, out: &mut Vec<(u32, u64, u64)>) -> Option<()> {
        if u16le(b, 0)? != EXTENT_MAGIC {
            return None;
        }
        let n = usize::from(u16le(b, 2)?);
        let level = u16le(b, 6)?;
        if level > depth {
            return None;
        }
        for i in 0..n {
            let e = b.get(12 + i * 12..24 + i * 12)?;
            if level == 0 {
                let len = u16le(e, 4)?;
                if len > 32768 {
                    // Uninitialized: reads as zeros, whatever the disk holds.
                    continue;
                }
                let start = u64::from(u16le(e, 6)?) << 32 | u64::from(u32le(e, 8)?);
                out.push((
                    u32le(e, 0)?,
                    start * self.block,
                    u64::from(len) * self.block,
                ));
            } else {
                let leaf = u64::from(u16le(e, 8)?) << 32 | u64::from(u32le(e, 4)?);
                let child = (self.read)(leaf * self.block, self.block as usize)?;
                self.node(&child, level - 1, out)?;
            }
        }
        Some(())
    }

    fn data(&self, inode: &[u8]) -> Option<Vec<u8>> {
        let size = u64::from(u32le(inode, 4)?) | u64::from(u32le(inode, 0x6c)?) << 32;
        if size > 1 << 30 {
            return None;
        }
        let mut out = Vec::new();
        for (off, len) in self.extents(inode)? {
            out.extend_from_slice(&(self.read)(off, len as usize)?);
        }
        out.truncate(size as usize);
        Some(out)
    }

    fn walk(
        &self,
        dir: u32,
        path: &mut Vec<u8>,
        depth: u32,
        files: &mut Vec<(Vec<u8>, u32, Vec<u8>)>,
    ) -> Option<()> {
        if depth > MAX_DEPTH || files.len() > MAX_FILES {
            return None;
        }
        let d = self.data(&self.inode(dir)?)?;
        let mut pos = 0;
        while pos + 8 <= d.len() {
            let ino = u32le(&d, pos)?;
            let rec = usize::from(u16le(&d, pos + 4)?);
            let nlen = usize::from(*d.get(pos + 6)?);
            if rec < 8 {
                return None;
            }
            let name = d.get(pos + 8..pos + 8 + nlen)?;
            pos += rec;
            if ino == 0 || name == b"." || name == b".." {
                continue;
            }
            let Some(inode) = self.inode(ino) else {
                continue;
            };
            let mode = u16le(&inode, 0)?;
            let len = path.len();
            if !path.is_empty() {
                path.push(b'/');
            }
            path.extend_from_slice(name);
            match mode & S_IFMT {
                S_IFREG => files.push((path.clone(), ino, inode)),
                S_IFDIR => {
                    let _ = self.walk(ino, path, depth + 1, files);
                }
                _ => {}
            }
            path.truncate(len);
        }
        Some(())
    }
}

/// The volume ranges holding the data of regular files, files by path, each file's
/// ranges in file order, and how many files. `None` when the volume is not an ext4
/// this reads.
pub fn file_ranges(read: &Read) -> Option<(Vec<(u64, u64)>, u64)> {
    let sb = read(1024, 1024)?;
    if u16le(&sb, 56)? != MAGIC {
        return None;
    }
    let log = u32le(&sb, 24)?;
    if log > 6 {
        return None;
    }
    let block = 1024u64 << log;
    let incompat = u32le(&sb, 96)?;
    if incompat & INCOMPAT_FILETYPE == 0 {
        return None;
    }
    let desc_size = if incompat & INCOMPAT_64BIT != 0 {
        usize::from(u16le(&sb, 254)?).max(32)
    } else {
        32
    };
    let inode_size = if u32le(&sb, 76)? == 0 {
        128
    } else {
        usize::from(u16le(&sb, 88)?)
    };
    let fs = Fs {
        read,
        block,
        inodes_per_group: u32le(&sb, 40)?.max(1),
        inode_size,
        desc_size,
        gdt: u64::from(u32le(&sb, 20)?) + 1,
    };
    let mut files = Vec::new();
    fs.walk(ROOT, &mut Vec::new(), 0, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut seen = std::collections::HashSet::new();
    let mut ranges = Vec::new();
    let mut n = 0;
    for (_, ino, inode) in files {
        if !seen.insert(ino) {
            continue;
        }
        if let Some(r) = fs.extents(&inode) {
            ranges.extend(r);
            n += 1;
        }
    }
    Some((ranges, n))
}
