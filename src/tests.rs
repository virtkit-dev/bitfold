use std::io::Write;

use flate2::Compression;
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};

use crate::{Kind, Limits, Node, Outcome, decompose, rebuild};

/// Bytes that compress but do not repeat within a chunk: a counter's decimal digits.
fn content(n: usize, seed: u64) -> Vec<u8> {
    let mut v = Vec::with_capacity(n);
    let mut i = seed;
    while v.len() < n {
        v.extend_from_slice(format!("{i} {} ", i.wrapping_mul(2654435761) % 1000003).as_bytes());
        i += 1;
    }
    v.truncate(n);
    v
}

fn gzip(b: &[u8], level: u32) -> Vec<u8> {
    let mut e = GzEncoder::new(Vec::new(), Compression::new(level));
    e.write_all(b).unwrap();
    e.finish().unwrap()
}

#[cfg(feature = "reflate")]
fn zstd_mt(b: &[u8], level: i32) -> Vec<u8> {
    let mut e = zstd::stream::write::Encoder::new(Vec::new(), level).unwrap();
    e.include_checksum(true).unwrap();
    e.multithread(1).unwrap();
    for piece in b.chunks(10_000) {
        e.write_all(piece).unwrap();
    }
    e.finish().unwrap()
}

/// A tar-like layout: each member padded to 512 bytes.
fn padded(parts: &[&[u8]]) -> Vec<u8> {
    let mut v = Vec::new();
    for p in parts {
        v.extend_from_slice(&[b'h'; 512]);
        v.extend_from_slice(p);
        v.resize(v.len().div_ceil(512) * 512, 0);
    }
    v
}

fn ar(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut v = b"!<arch>\n".to_vec();
    for (name, data) in members {
        v.extend_from_slice(
            format!(
                "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                0,
                0,
                0,
                100644,
                data.len()
            )
            .as_bytes(),
        );
        v.extend_from_slice(data);
        if data.len() % 2 == 1 {
            v.push(b'\n');
        }
    }
    v
}

fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut v = Vec::new();
    for (name, data) in entries {
        let mut e = DeflateEncoder::new(Vec::new(), Compression::default());
        e.write_all(data).unwrap();
        let c = e.finish().unwrap();
        v.extend_from_slice(b"PK\x03\x04");
        v.extend_from_slice(&20u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&8u16.to_le_bytes());
        v.extend_from_slice(&[0; 8]);
        v.extend_from_slice(&(c.len() as u32).to_le_bytes());
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(&(name.len() as u16).to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(name.as_bytes());
        v.extend_from_slice(&c);
    }
    v.extend_from_slice(b"PK\x05\x06 central directory stand-in");
    v
}

fn decomposed(input: &[u8]) -> crate::Decomposed {
    let d = decompose(input, &Limits::default());
    let mut out = Vec::new();
    rebuild(&d.recipe.root, &d.leaves, &mut out).unwrap();
    assert!(out == input, "the rebuild differs");
    d
}

fn count(d: &crate::Decomposed, kind: Kind) -> usize {
    d.streams
        .iter()
        .filter(|s| s.kind == kind && s.outcome == Outcome::Decomposed)
        .count()
}

#[cfg(feature = "reflate")]
fn leaf_bytes(d: &crate::Decomposed) -> usize {
    d.leaves.iter().map(Vec::len).sum()
}

#[test]
fn a_gzip_file_becomes_its_content() {
    let plain = content(300_000, 1);
    for level in [1, 6, 9] {
        let d = decomposed(&gzip(&plain, level));
        assert_eq!(count(&d, Kind::Gzip), 1, "level {level}");
        assert_eq!(d.leaves, vec![plain.clone()], "level {level}");
    }
}

#[test]
fn a_gzip_stream_larger_than_a_piece_is_rebuilt() {
    let plain = content(3 << 20, 2);
    let limits = Limits {
        deflate_piece: 1 << 20,
        ..Limits::default()
    };
    let input = gzip(&plain, 6);
    let d = decompose(&input, &limits);
    let Node::Concat(parts) = &d.recipe.root else {
        panic!("{:?}", d.recipe.root)
    };
    let Some(Node::Deflate { chunks, .. }) = parts.get(1) else {
        panic!("{parts:?}")
    };
    assert!(chunks.len() > 2, "{} pieces", chunks.len());
    let mut out = Vec::new();
    rebuild(&d.recipe.root, &d.leaves, &mut out).unwrap();
    assert!(out == input);
}

fn codec_frame(b: &[u8], level: zstd_codec::Level, pledged: bool) -> Vec<u8> {
    let size = pledged.then_some(b.len() as u64);
    // A checksum on unpledged frames only, so both settings are covered.
    let e = zstd_codec::Encoder::new(level).with_checksum(!pledged);
    let mut w = zstd_codec::Writer::with_state(Vec::new(), size, e);
    w.write_all(b).unwrap();
    w.finish().unwrap().0
}

#[test]
fn zstd_codec_frames_are_rebuilt() {
    let plain = content(700_000, 13);
    for level in [zstd_codec::Level::Fast, zstd_codec::Level::Best] {
        for pledged in [false, true] {
            let frame = codec_frame(&plain, level, pledged);
            assert_eq!(crate::zstd::frame_len(&frame).unwrap(), frame.len());
            let d = decomposed(&ar(&[("data.tar.zst", &frame), ("tail", b"x")]));
            assert_eq!(count(&d, Kind::Zstd), 1, "{level:?} pledged {pledged}");
            assert_eq!(d.leaves, vec![plain.clone()]);
        }
    }
}

#[test]
fn the_length_of_one_frame_among_several() {
    let a = codec_frame(&content(300_000, 14), zstd_codec::Level::Fast, false);
    let b = codec_frame(&content(10_000, 15), zstd_codec::Level::Fast, true);
    let both = [a.as_slice(), b.as_slice()].concat();
    assert_eq!(crate::zstd::frame_len(&both).unwrap(), a.len());
    assert!(crate::zstd::frame_len(&a[..a.len() - 1]).is_err());
}

#[cfg(feature = "reflate")]
#[test]
fn multithreaded_zstd_frames_in_a_deb_are_rebuilt() {
    let control = content(5_000, 3);
    let data = padded(&[&content(400_000, 4), &gzip(&content(100_000, 5), 9)]);
    let deb = ar(&[
        ("debian-binary", b"2.0\n"),
        ("control.tar.zst", &zstd_mt(&control, 3)),
        ("data.tar.zst", &zstd_mt(&data, 3)),
    ]);
    let d = decomposed(&deb);
    assert_eq!(count(&d, Kind::Ar), 1);
    assert_eq!(count(&d, Kind::Zstd), 2);
    // The gzip file inside data.tar is decoded too.
    assert_eq!(count(&d, Kind::Gzip), 1);
    assert!(leaf_bytes(&d) > 500_000, "{} leaf bytes", leaf_bytes(&d));
}

#[test]
fn deflated_zip_entries_are_rebuilt() {
    let a = content(200_000, 6);
    let b = content(150_000, 7);
    let d = decomposed(&zip(&[("a", &a), ("b", &b)]));
    assert_eq!(count(&d, Kind::ZipEntry), 2);
    assert_eq!(d.leaves, vec![a, b]);
}

#[test]
fn a_stream_in_an_image_is_found_at_an_aligned_offset() {
    let inner = gzip(&content(200_000, 8), 6);
    let image = padded(&[&content(100_000, 9), &inner, &content(50_000, 10)]);
    let d = decomposed(&image);
    assert_eq!(count(&d, Kind::Gzip), 1);
}

#[test]
fn a_truncated_stream_stays_raw() {
    let mut cut = gzip(&content(100_000, 11), 6);
    cut.truncate(cut.len() / 2);
    let d = decomposed(&padded(&[&cut]));
    assert_eq!(count(&d, Kind::Gzip), 0);
}

#[test]
fn the_recipe_round_trips() {
    let d = decomposed(&gzip(&content(100_000, 12), 6));
    let back = crate::Recipe::from_bytes(&d.recipe.to_bytes()).unwrap();
    assert_eq!(back, d.recipe);
}

#[test]
fn zlib_streams_in_a_pdf_are_rebuilt() {
    let mut pdf = b"%PDF-1.7\n".to_vec();
    for (i, seed) in [16u64, 17].into_iter().enumerate() {
        let mut e = ZlibEncoder::new(Vec::new(), Compression::default());
        e.write_all(&content(120_000, seed)).unwrap();
        let z = e.finish().unwrap();
        let eol: &[u8] = if i == 0 { b"\n" } else { b"\r\n" };
        pdf.extend_from_slice(
            format!(
                "{i} 0 obj\n<< /Length {} /Filter /FlateDecode >>\nstream",
                z.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(eol);
        pdf.extend_from_slice(&z);
        pdf.extend_from_slice(b"\nendstream\nendobj\n");
    }
    pdf.extend_from_slice(b"%%EOF\n");
    let d = decomposed(&pdf);
    assert_eq!(count(&d, Kind::Zlib), 2);
}

#[cfg(feature = "liblzma")]
fn xz(b: &[u8], preset: u32, threads: u32) -> Vec<u8> {
    use liblzma::stream::{Check, MtStreamBuilder};
    let s = if threads > 0 {
        MtStreamBuilder::new()
            .preset(preset)
            .check(Check::Crc64)
            .threads(threads)
            .encoder()
            .unwrap()
    } else {
        liblzma::stream::Stream::new_easy_encoder(preset, Check::Crc64).unwrap()
    };
    let mut w = liblzma::write::XzEncoder::new_stream(Vec::new(), s);
    for piece in b.chunks(10_000) {
        w.write_all(piece).unwrap();
    }
    w.finish().unwrap()
}

#[cfg(feature = "liblzma")]
#[test]
fn xz_streams_in_a_deb_are_rebuilt() {
    let data = content(400_000, 18);
    let extreme = liblzma::stream::PRESET_EXTREME;
    // Presets 3 and 4, 5 and 6 share a dictionary; extreme presets share their base's.
    for (preset, threads) in [
        (6, 4),
        (6, 0),
        (9, 2),
        (1, 0),
        (4, 0),
        (5, 2),
        (6 | extreme, 2),
    ] {
        let deb = ar(&[
            ("debian-binary", b"2.0\n"),
            ("data.tar.xz", &xz(&data, preset, threads)),
        ]);
        assert_eq!(count(&decomposed(&deb), Kind::Xz), 0, "off by default");
        let d = decompose(
            &deb,
            &Limits {
                xz: true,
                ..Limits::default()
            },
        );
        let mut out = Vec::new();
        rebuild(&d.recipe.root, &d.leaves, &mut out).unwrap();
        assert!(out == deb);
        assert_eq!(count(&d, Kind::Xz), 1, "preset {preset} threads {threads}");
        assert_eq!(d.leaves, vec![data.clone()]);
    }
}

/// A frame no profile writes again: libzstd with a window its levels do not use.
#[cfg(feature = "reflate")]
#[test]
fn zstd_frames_no_profile_writes_are_kept_with_corrections() {
    let plain = content(600_000, 16);
    let mut e = zstd::stream::write::Encoder::new(Vec::new(), 19).unwrap();
    e.window_log(21).unwrap();
    e.write_all(&plain).unwrap();
    let frame = e.finish().unwrap();
    assert!(crate::zstd::find_profile(&frame, &plain).is_none());
    let d = decomposed(&ar(&[("data.tar.zst", &frame)]));
    assert_eq!(count(&d, Kind::Zstd), 1);
    assert_eq!(d.leaves, vec![plain]);
    assert!(matches!(
        find(&d.recipe.root),
        Some(Node::ZstdReflate { .. })
    ));
}

#[cfg(feature = "reflate")]
fn find(n: &Node) -> Option<&Node> {
    match n {
        Node::ZstdReflate { .. } => Some(n),
        Node::Concat(parts) => parts.iter().find_map(find),
        Node::Deflate { plain, .. } | Node::Zstd { plain, .. } | Node::Xz { plain, .. } => {
            find(plain)
        }
        _ => None,
    }
}

#[test]
fn streams_a_store_gains_nothing_from_are_kept_whole() {
    let inner = gzip(&content(300_000, 19), 6);
    let input = padded(&[&content(200_000, 20), &inner]);
    let d = decomposed(&input);
    assert_eq!(count(&d, Kind::Gzip), 1);
    // A store that holds nothing pays for every byte: the gzip file is smaller than its
    // content.
    let (p, pruned) = crate::prune(d, &mut |b: &[u8]| b.len() as u64);
    assert_eq!(pruned.streams, 1);
    let mut out = Vec::new();
    rebuild(&p.recipe.root, &p.leaves, &mut out).unwrap();
    assert!(out == input);
    // A store that holds every content pays for nothing it has.
    let d = decomposed(&input);
    let plain = content(300_000, 19);
    let (p, pruned) = crate::prune(d, &mut |b: &[u8]| {
        if b == plain { 0 } else { b.len() as u64 }
    });
    assert_eq!(pruned.streams, 0);
    let mut out = Vec::new();
    rebuild(&p.recipe.root, &p.leaves, &mut out).unwrap();
    assert!(out == input);
}

/// A stream-optimized VMDK image of `grains` (sector, content, and whether zlib at
/// level 1 wrote it rather than another encoder at level 9), with a grain table
/// between the grains and an end-of-stream marker.
fn vmdk(grains: &[(u64, &[u8], bool)]) -> Vec<u8> {
    let mut v = vec![0u8; 512];
    v[..4].copy_from_slice(b"KDMV");
    v[4..8].copy_from_slice(&3u32.to_le_bytes());
    v[8..12].copy_from_slice(&(1u32 | 1 << 16 | 1 << 17).to_le_bytes());
    v[20..28].copy_from_slice(&128u64.to_le_bytes());
    v[64..72].copy_from_slice(&1u64.to_le_bytes());
    v[77..79].copy_from_slice(&1u16.to_le_bytes());
    for (i, (lba, data, zlib)) in grains.iter().enumerate() {
        let z = if *zlib {
            crate::vmdk::compress(data, 1).unwrap()
        } else {
            let mut e = ZlibEncoder::new(Vec::new(), Compression::new(9));
            e.write_all(data).unwrap();
            e.finish().unwrap()
        };
        v.extend_from_slice(&lba.to_le_bytes());
        v.extend_from_slice(&(z.len() as u32).to_le_bytes());
        v.extend_from_slice(&z);
        v.resize(v.len().div_ceil(512) * 512, 0);
        if i == 0 {
            // A grain table marker: one sector of metadata after the marker's own.
            v.extend_from_slice(&1u64.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&1u32.to_le_bytes());
            v.resize(v.len() + 496, 0);
            v.extend_from_slice(&[7u8; 512]);
        }
    }
    v.extend_from_slice(&[0u8; 512]);
    v
}

#[test]
fn vmdk_grains_become_the_disk_content() {
    let a = content(65536, 1);
    let b = gzip(&content(40_000, 2), 6);
    let mut b = padded(&[&b]);
    b.resize(65536, 0);
    let c = content(30_000, 1 << 40);
    let input = vmdk(&[(0, &a, true), (128, &b, true), (640, &c, false)]);
    let d = decomposed(&input);
    assert_eq!(count(&d, Kind::Vmdk), 1);
    // The gzip stream in the second grain is found in the disk's content.
    assert_eq!(count(&d, Kind::Gzip), 1);
    assert!(d.leaves.iter().any(|l| l.starts_with(&a)));
    // The third grain, which zlib at the image's level does not write again, stays as
    // it is.
    assert!(
        !d.leaves
            .iter()
            .any(|l| l.windows(1000).any(|w| w == &c[..1000]))
    );
}

fn c_zlib(p: &[u8], level: i32) -> Vec<u8> {
    let mut n = unsafe { libz_sys::compressBound(p.len() as libz_sys::uLong) };
    let mut out = vec![0u8; n as usize];
    // SAFETY: `out` holds `n` bytes; compress2 writes at most that many.
    let r = unsafe {
        libz_sys::compress2(
            out.as_mut_ptr(),
            &mut n,
            p.as_ptr(),
            p.len() as libz_sys::uLong,
            level,
        )
    };
    assert_eq!(r, libz_sys::Z_OK);
    out.truncate(n as usize);
    out
}

#[test]
fn the_zlib_port_writes_what_zlib_writes() {
    let mut rng = 0x2545_f491_4f6c_dd1du64;
    let mut noise = |n: usize| -> Vec<u8> {
        (0..n)
            .map(|_| {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                rng as u8
            })
            .collect()
    };
    let text = content(400_000, 7);
    let mut mixed = Vec::new();
    for i in 0..40 {
        mixed.extend_from_slice(&text[i * 3000..i * 3000 + 2000 + i * 37]);
        mixed.extend_from_slice(&noise(500 + i * 91));
        mixed.extend(std::iter::repeat_n(i as u8, i * 50));
    }
    // Few symbols and long runs: trees that need their lengths limited.
    let skewed: Vec<u8> = (0..300_000u32)
        .map(|i| match i.trailing_zeros() {
            0 => b'a',
            z => b'a' + z as u8,
        })
        .collect();
    let inputs: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"a".to_vec(),
        b"abcabcabc".to_vec(),
        vec![0; 200_000],
        noise(100_000),
        text.clone(),
        mixed,
        skewed,
    ];
    for (k, input) in inputs.iter().enumerate() {
        for level in 1..=9 {
            let ours = crate::zlib::compress(input, level).unwrap();
            assert!(ours == c_zlib(input, level), "input {k}, level {level}");
        }
    }
}

/// Filesystems holding `a/one` (12000 lines `file one line N`), `b/two` (6000 lines
/// `file two line N`) and `c` (`small`), as `mkfs.btrfs --rootdir` and
/// `mkfs.ext4 -b 1024 -d` write them.
fn fixture(name: &str) -> Vec<u8> {
    let z: &[u8] = match name {
        "btrfs" => include_bytes!("fixtures/btrfs.img.zst"),
        _ => include_bytes!("fixtures/ext4.img.zst"),
    };
    zstd_codec::Decoder::new()
        .decode_to_vec(z, 1 << 30)
        .unwrap()
}

fn lines(name: &str, n: usize) -> Vec<u8> {
    (0..n)
        .flat_map(|i| format!("file {name} line {i}\n").into_bytes())
        .collect()
}

#[test]
fn filesystem_files_come_first_in_path_order() {
    let (one, two) = (lines("one", 12000), lines("two", 6000));
    for name in ["btrfs", "ext4"] {
        let img = fixture(name);
        let disk = crate::layout::Disk::new(&img, vec![(0, 0, img.len() as u64)]);
        let (pieces, found) = crate::layout::order(&disk).unwrap();
        assert!(found.files >= 2, "{name}");
        let arranged = crate::layout::arrange(&pieces, &img);
        assert!(arranged.starts_with(&one), "{name}");
        let after = one.len().next_multiple_of(1024);
        assert!(arranged[after..].starts_with(&two), "{name}");
        assert!(
            crate::layout::restore(&pieces, &arranged).unwrap() == img,
            "{name}"
        );
        let back = crate::layout::decode(&crate::layout::encode(&pieces)).unwrap();
        assert_eq!(back, pieces, "{name}");
    }
}

/// A disk with a GPT whose partitions hold `parts`, each at a MiB boundary.
fn gpt_disk(parts: &[&[u8]]) -> Vec<u8> {
    let mut disk = vec![0u8; 1 << 20];
    let mut entries = Vec::new();
    for p in parts {
        let first = disk.len() as u64 / 512;
        disk.extend_from_slice(p);
        disk.resize(disk.len().next_multiple_of(1 << 20), 0);
        let mut e = [0u8; 128];
        e[..16].copy_from_slice(&[0x0f; 16]);
        e[32..40].copy_from_slice(&first.to_le_bytes());
        e[40..48].copy_from_slice(&(disk.len() as u64 / 512 - 1).to_le_bytes());
        entries.extend_from_slice(&e);
    }
    disk[512..520].copy_from_slice(b"EFI PART");
    disk[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes());
    disk[512 + 80..512 + 84].copy_from_slice(&(parts.len() as u32).to_le_bytes());
    disk[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes());
    disk[1024..1024 + entries.len()].copy_from_slice(&entries);
    disk
}

#[test]
fn a_disk_image_is_rebuilt_from_its_files_in_path_order() {
    let input = gpt_disk(&[&fixture("ext4"), &fixture("btrfs")]);
    let d = decomposed(&input);
    assert_eq!(count(&d, Kind::Disk), 1);
    assert_eq!(count(&d, Kind::Btrfs), 1);
    assert_eq!(count(&d, Kind::Ext4), 1);
    let one = lines("one", 12000);
    assert!(
        d.leaves
            .iter()
            .any(|l| l.windows(one.len()).any(|w| w == one))
    );
}
