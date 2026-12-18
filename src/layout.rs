//! A disk's content in an order that stays alike between builds: the data of each
//! file, files by path, then everything else in disk order.
//!
//! The disk is read through GPT partitions and LVM logical volumes made of linear
//! segments on one physical volume, down to the filesystems [`crate::btrfs`] and
//! [`crate::ext4`] read. Anything else keeps its place among the rest.

use crate::{btrfs, ext4};

const SECTOR: u64 = 512;

/// A disk whose bytes a plain text holds piecewise; absent bytes read as zeros.
pub struct Disk<'a> {
    plain: &'a [u8],
    /// (disk offset, plain offset, length), by disk offset, not overlapping.
    map: Vec<(u64, u64, u64)>,
}

impl<'a> Disk<'a> {
    pub fn new(plain: &'a [u8], mut map: Vec<(u64, u64, u64)>) -> Disk<'a> {
        map.sort_by_key(|m| m.0);
        Disk { plain, map }
    }

    /// Calls `f` with each (disk offset, plain offset, length) the disk range covers.
    fn each(&self, off: u64, len: u64, f: &mut dyn FnMut(u64, u64, u64)) {
        let end = off.saturating_add(len);
        let mut i = self.map.partition_point(|m| m.0 + m.2 <= off);
        while let Some(&(d, p, l)) = self.map.get(i) {
            if d >= end {
                break;
            }
            let s = d.max(off);
            let e = (d + l).min(end);
            f(s, p + (s - d), e - s);
            i += 1;
        }
    }

    fn read(&self, off: u64, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        self.each(off, len as u64, &mut |d, p, l| {
            let at = (d - off) as usize;
            if let Some(src) = self.plain.get(p as usize..(p + l) as usize) {
                out[at..at + l as usize].copy_from_slice(src);
            }
        });
        out
    }
}

/// A volume: (volume offset, disk offset, length) segments, by volume offset.
#[derive(Clone)]
struct Vol {
    segs: Vec<(u64, u64, u64)>,
    len: u64,
}

impl Vol {
    fn whole(off: u64, len: u64) -> Vol {
        Vol {
            segs: vec![(0, off, len)],
            len,
        }
    }

    /// Calls `f` with each disk range `[off, off + len)` of the volume covers.
    fn each(&self, off: u64, len: u64, f: &mut dyn FnMut(u64, u64, u64)) -> bool {
        let end = off.saturating_add(len);
        if end > self.len {
            return false;
        }
        for &(v, d, l) in &self.segs {
            let s = v.max(off);
            let e = (v + l).min(end);
            if s < e {
                f(s - off, d + (s - v), e - s);
            }
        }
        true
    }

    fn read(&self, disk: &Disk, off: u64, len: usize) -> Option<Vec<u8>> {
        let mut out = vec![0u8; len];
        self.each(off, len as u64, &mut |at, d, l| {
            let b = disk.read(d, l as usize);
            out[at as usize..(at + l) as usize].copy_from_slice(&b);
        })
        .then_some(out)
    }

    /// The volume range as a volume of its own.
    fn sub(&self, off: u64, len: u64) -> Option<Vol> {
        let mut segs = Vec::new();
        self.each(off, len, &mut |at, d, l| segs.push((at, d, l)))
            .then_some(Vol { segs, len })
    }
}

fn u32le(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
fn u64le(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// The GPT partitions of the disk, as volumes.
fn gpt(disk: &Disk, size: u64) -> Vec<Vol> {
    let h = disk.read(SECTOR, 512);
    if &h[..8] != b"EFI PART" {
        return Vec::new();
    }
    let (Some(lba), Some(n), Some(esize)) = (u64le(&h, 72), u32le(&h, 80), u32le(&h, 84)) else {
        return Vec::new();
    };
    let (n, esize) = (n.min(1024) as usize, esize as usize);
    if esize < 128 {
        return Vec::new();
    }
    let t = disk.read(lba.saturating_mul(SECTOR), n * esize);
    let mut vols = Vec::new();
    for e in t.chunks_exact(esize) {
        if e[..16].iter().all(|&b| b == 0) {
            continue;
        }
        let (Some(first), Some(last)) = (u64le(e, 32), u64le(e, 40)) else {
            continue;
        };
        let off = first.saturating_mul(SECTOR);
        let len = (last.saturating_sub(first) + 1).saturating_mul(SECTOR);
        if last >= first && off.saturating_add(len) <= size {
            vols.push(Vol::whole(off, len));
        }
    }
    vols
}

/// LVM's text metadata: sections of assignments.
#[derive(Default)]
struct Section {
    values: Vec<(String, Value)>,
    sections: Vec<(String, Section)>,
}

enum Value {
    Num(i64),
    Str(String),
    List(Vec<Value>),
}

impl Section {
    fn num(&self, k: &str) -> Option<i64> {
        self.values.iter().find_map(|(n, v)| match v {
            Value::Num(x) if n == k => Some(*x),
            _ => None,
        })
    }
    fn get(&self, k: &str) -> Option<&Value> {
        self.values.iter().find_map(|(n, v)| (n == k).then_some(v))
    }
    fn section(&self, k: &str) -> Option<&Section> {
        self.sections
            .iter()
            .find_map(|(n, s)| (n == k).then_some(s))
    }
}

struct Lexer<'t> {
    t: &'t [u8],
    i: usize,
}

impl Lexer<'_> {
    fn skip(&mut self) {
        while let Some(&c) = self.t.get(self.i) {
            if c == b'#' {
                while self.t.get(self.i).is_some_and(|&c| c != b'\n') {
                    self.i += 1;
                }
            } else if c.is_ascii_whitespace() {
                self.i += 1;
            } else {
                break;
            }
        }
    }

    fn word(&mut self) -> Option<String> {
        self.skip();
        let s = self.i;
        while self
            .t
            .get(self.i)
            .is_some_and(|c| c.is_ascii_alphanumeric() || b"_-.+".contains(c))
        {
            self.i += 1;
        }
        (self.i > s).then(|| String::from_utf8_lossy(&self.t[s..self.i]).into_owned())
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip();
        self.t.get(self.i).copied()
    }

    fn value(&mut self) -> Option<Value> {
        match self.peek()? {
            b'"' => {
                self.i += 1;
                let s = self.i;
                while self.t.get(self.i).is_some_and(|&c| c != b'"') {
                    self.i += 1;
                }
                let v = String::from_utf8_lossy(self.t.get(s..self.i)?).into_owned();
                self.i += 1;
                Some(Value::Str(v))
            }
            b'[' => {
                self.i += 1;
                let mut v = Vec::new();
                loop {
                    match self.peek()? {
                        b']' => {
                            self.i += 1;
                            return Some(Value::List(v));
                        }
                        b',' => self.i += 1,
                        _ => v.push(self.value()?),
                    }
                }
            }
            _ => self.word()?.parse().ok().map(Value::Num),
        }
    }

    fn section(&mut self, depth: u32) -> Option<Section> {
        let mut s = Section::default();
        loop {
            match self.peek() {
                None => return (depth == 0).then_some(s),
                Some(b'}') => {
                    self.i += 1;
                    return (depth > 0).then_some(s);
                }
                _ => {}
            }
            let name = self.word()?;
            match self.peek()? {
                b'=' => {
                    self.i += 1;
                    let v = self.value()?;
                    s.values.push((name, v));
                }
                b'{' if depth < 8 => {
                    self.i += 1;
                    let inner = self.section(depth + 1)?;
                    s.sections.push((name, inner));
                }
                _ => return None,
            }
        }
    }
}

/// The logical volumes of an LVM physical volume, by name, as volumes of the disk.
fn lvm(disk: &Disk, pv: &Vol) -> Vec<Vol> {
    lvm_volumes(disk, pv).unwrap_or_default()
}

fn lvm_volumes(disk: &Disk, pv: &Vol) -> Option<Vec<Vol>> {
    let (label, at) = (0..4u64).find_map(|s| {
        let b = pv.read(disk, s * SECTOR, 512)?;
        (&b[..8] == b"LABELONE" && &b[24..32] == b"LVM2 001").then_some((b, s * SECTOR))
    })?;
    let ph = at + u64::from(u32le(&label, 20)?);
    let h = pv.read(disk, ph, 512)?;
    // Data areas, then metadata areas, each list ended by a null entry.
    let mut i = 40;
    while u64le(&h, i)? != 0 {
        i += 16;
    }
    i += 16;
    let mda = u64le(&h, i)?;
    let m = pv.read(disk, mda, 512)?;
    if m.get(4..20) != Some(b" LVM2 x[5A%r0N*>") {
        return None;
    }
    let (toff, tlen) = (u64le(&m, 40)?, u64le(&m, 48)?);
    if tlen == 0 || tlen > 1 << 20 || toff.saturating_add(tlen) > u64le(&m, 32)? {
        return None;
    }
    let text = pv.read(disk, mda + toff, tlen as usize)?;
    let text = text.split(|&c| c == 0).next()?;
    let top = Lexer { t: text, i: 0 }.section(0)?;
    let (_, vg) = top.sections.first()?;
    let ext = u64::try_from(vg.num("extent_size")?).ok()? * SECTOR;
    let pvs = vg.section("physical_volumes")?;
    if pvs.sections.len() != 1 {
        return None;
    }
    let (pv_name, pvs0) = &pvs.sections[0];
    let pe_start = u64::try_from(pvs0.num("pe_start")?).ok()? * SECTOR;
    let mut lvs: Vec<(&String, Vol)> = Vec::new();
    for (name, lv) in &vg.section("logical_volumes")?.sections {
        let mut segs = Vec::new();
        let mut len = 0;
        for (_, seg) in &lv.sections {
            let (Some(start), Some(count)) = (seg.num("start_extent"), seg.num("extent_count"))
            else {
                continue;
            };
            let linear = matches!(seg.get("type"), Some(Value::Str(t)) if t == "striped")
                && seg.num("stripe_count") == Some(1);
            let Some(Value::List(stripes)) = seg.get("stripes") else {
                continue;
            };
            let (true, [Value::Str(p), Value::Num(pe)]) = (linear, &stripes[..]) else {
                continue;
            };
            if p != pv_name {
                continue;
            }
            let (start, count, pe) = (
                u64::try_from(start).ok()?,
                u64::try_from(count).ok()?,
                u64::try_from(*pe).ok()?,
            );
            let v = pv.sub(pe_start + pe * ext, count * ext)?;
            for (o, d, l) in v.segs {
                segs.push((start * ext + o, d, l));
            }
            len = len.max((start + count) * ext);
        }
        segs.sort_by_key(|s| s.0);
        if !segs.is_empty() {
            lvs.push((name, Vol { segs, len }));
        }
    }
    lvs.sort_by(|a, b| a.0.cmp(b.0));
    Some(lvs.into_iter().map(|(_, v)| v).collect())
}

/// What [`order`] found.
#[derive(Debug, Default, Clone, Copy)]
pub struct Found {
    pub btrfs: u32,
    pub ext4: u32,
    pub files: u64,
    /// Plain bytes moved into file order.
    pub bytes: u64,
}

/// The plain text's pieces, (offset, length), in the order that puts the data of the
/// files the disk's filesystems hold first, files by path, then the rest in plain
/// order. `None` when no filesystem was read.
pub fn order(disk: &Disk) -> Option<(Vec<(u64, u64)>, Found)> {
    let size = disk.map.last().map_or(0, |m| m.0 + m.2);
    let mut vols = gpt(disk, size);
    if vols.is_empty() {
        vols.push(Vol::whole(0, size));
    }
    let mut lvs = Vec::new();
    for v in &vols {
        lvs.extend(lvm(disk, v));
    }
    vols.extend(lvs);

    let sectors = disk.plain.len().div_ceil(SECTOR as usize);
    let mut claimed = vec![false; sectors];
    let mut pieces: Vec<(u64, u64)> = Vec::new();
    let mut found = Found::default();
    for v in &vols {
        let read = |off: u64, len: usize| v.read(disk, off, len);
        let ranges = if btrfs::is_btrfs(&read) {
            let r = btrfs::file_ranges(&read);
            found.btrfs += u32::from(r.is_some());
            r
        } else if ext4::is_ext4(&read) {
            let r = ext4::file_ranges(&read);
            found.ext4 += u32::from(r.is_some());
            r
        } else {
            None
        };
        let Some((ranges, files)) = ranges else {
            continue;
        };
        found.files += files;
        for (off, len) in ranges {
            v.each(off, len, &mut |_, d, l| {
                disk.each(d, l, &mut |_, p, l| {
                    // Whole sectors only, each once: a sector two files share, or one
                    // file twice, stays with the first.
                    let (s, e) = (p.div_ceil(SECTOR), (p + l) / SECTOR);
                    let mut k = s;
                    while k < e {
                        if claimed[k as usize] {
                            k += 1;
                            continue;
                        }
                        let run = k;
                        while k < e && !claimed[k as usize] {
                            claimed[k as usize] = true;
                            k += 1;
                        }
                        push(&mut pieces, run * SECTOR, (k - run) * SECTOR);
                        found.bytes += (k - run) * SECTOR;
                    }
                });
            });
        }
    }
    if found.bytes == 0 {
        return None;
    }
    let total = disk.plain.len() as u64;
    let mut k = 0usize;
    while k < sectors {
        if claimed[k] {
            k += 1;
            continue;
        }
        let run = k;
        while k < sectors && !claimed[k] {
            k += 1;
        }
        let s = run as u64 * SECTOR;
        push(&mut pieces, s, (k as u64 * SECTOR).min(total) - s);
    }
    Some((pieces, found))
}

fn push(pieces: &mut Vec<(u64, u64)>, off: u64, len: u64) {
    if let Some(last) = pieces.last_mut()
        && last.0 + last.1 == off
    {
        last.1 += len;
        return;
    }
    pieces.push((off, len));
}

/// Pieces as varints: each offset as its difference from the end of the piece before,
/// zigzag-coded, then its length.
pub fn encode(pieces: &[(u64, u64)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut end = 0u64;
    for &(off, len) in pieces {
        let d = off.wrapping_sub(end) as i64;
        varint(&mut out, ((d << 1) ^ (d >> 63)) as u64);
        varint(&mut out, len);
        end = off + len;
    }
    out
}

fn varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// The pieces [`encode`] wrote.
pub fn decode(b: &[u8]) -> Option<Vec<(u64, u64)>> {
    let mut pieces = Vec::new();
    let mut i = 0;
    let mut end = 0u64;
    let next = |i: &mut usize| -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let c = *b.get(*i)?;
            *i += 1;
            v |= u64::from(c & 0x7f) << shift;
            if c & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    };
    while i < b.len() {
        let z = next(&mut i)?;
        let d = ((z >> 1) as i64) ^ -((z & 1) as i64);
        let len = next(&mut i)?;
        let off = end.checked_add_signed(d)?;
        pieces.push((off, len));
        end = off.checked_add(len)?;
    }
    Some(pieces)
}

/// The plain text whose pieces `ordered` holds in order: each piece goes back to its
/// offset. Fails unless the pieces cover the text exactly once.
pub fn restore(pieces: &[(u64, u64)], ordered: &[u8]) -> Option<Vec<u8>> {
    let total: u64 = pieces.iter().try_fold(0u64, |a, p| a.checked_add(p.1))?;
    if total != ordered.len() as u64 {
        return None;
    }
    let mut sorted: Vec<(u64, u64)> = pieces.to_vec();
    sorted.sort_unstable();
    let mut at = 0;
    for &(off, len) in &sorted {
        if off != at {
            return None;
        }
        at = off + len;
    }
    let mut out = vec![0u8; ordered.len()];
    let mut pos = 0usize;
    for &(off, len) in pieces {
        let (off, len) = (off as usize, len as usize);
        out[off..off + len].copy_from_slice(&ordered[pos..pos + len]);
        pos += len;
    }
    Some(out)
}

/// The plain text in the pieces' order.
pub fn arrange(pieces: &[(u64, u64)], plain: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(plain.len());
    for &(off, len) in pieces {
        out.extend_from_slice(&plain[off as usize..(off + len) as usize]);
    }
    out
}
