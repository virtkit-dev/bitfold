//! Analyze embedded streams and estimate incremental storage with FastCDC.
//!
//! `bitfold analyze FILE…` verifies each rebuild with SHA-256 and reports scan results.
//! `bitfold measure OLD NEW` also compares storage for raw, decomposed and pruned
//! data. Both commands keep the input and reconstruction in memory.

use std::collections::{BTreeMap, HashSet};
use std::time::Instant;

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use vk_bitfold::{Decomposed, Kind, Limits, Outcome, decompose, prune, rebuild};

struct Cdc {
    min: usize,
    avg: usize,
    max: usize,
}

const REGISTRY: Cdc = Cdc {
    min: 1 << 20,
    avg: 4 << 20,
    max: 16 << 20,
};
const TASK: Cdc = Cdc {
    min: 256 << 10,
    avg: 1 << 20,
    max: 4 << 20,
};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut cdc = &REGISTRY;
    let mut limits = Limits::default();
    let mut rest = Vec::new();
    for a in &args {
        match a.as_str() {
            "--cdc=registry" => cdc = &REGISTRY,
            "--cdc=task" => cdc = &TASK,
            "--xz" => limits.xz = true,
            _ if a.starts_with("--max-plain=") => {
                let gib: u64 = a["--max-plain=".len()..]
                    .parse()
                    .context("--max-plain takes GiB")?;
                limits.max_plain = gib << 30;
            }
            _ => rest.push(a.as_str()),
        }
    }
    match rest.as_slice() {
        ["analyze", files @ ..] if !files.is_empty() => {
            for f in files {
                load(f, &limits)?;
            }
            Ok(())
        }
        ["measure", old, new] => measure(old, new, cdc, &limits),
        _ => bail!(
            "usage: bitfold [--xz] [--max-plain=GIB] analyze FILE… | bitfold [--xz] [--max-plain=GIB] [--cdc=registry|task] measure OLD NEW"
        ),
    }
}

fn read(path: &str) -> Result<Vec<u8>> {
    std::fs::read(path).with_context(|| format!("reading {path}"))
}

fn mib(n: u64) -> String {
    format!("{:.2} MiB", n as f64 / (1u64 << 20) as f64)
}

/// Decompose `path`, check the rebuild and print what was found.
fn load(path: &str, limits: &Limits) -> Result<(Vec<u8>, Decomposed)> {
    let input = read(path)?;
    let t = Instant::now();
    let d = decompose(&input, limits);
    let took = t.elapsed();
    let t = Instant::now();
    let mut out = Vec::with_capacity(input.len());
    rebuild(&d.recipe.root, &d.leaves, &mut out).context("rebuilding")?;
    if Sha256::digest(&out) != Sha256::digest(&input) {
        bail!("{path}: the rebuild differs from the input");
    }
    let rebuilt = t.elapsed();
    let leaves: u64 = d.leaves.iter().map(|l| l.len() as u64).sum();
    println!(
        "{path}: {} in, {} leaves in {} of leaves, {} of corrections and inline bytes, recipe {} B; decomposed in {took:.1?}, rebuilt and verified in {rebuilt:.1?}",
        mib(input.len() as u64),
        d.leaves.len(),
        mib(leaves),
        mib(d.recipe.root.overhead()),
        d.recipe.to_bytes().len(),
    );
    let mut by: BTreeMap<(Kind, &str), (u32, u64, u64)> = BTreeMap::new();
    for s in &d.streams {
        let o = match &s.outcome {
            Outcome::Decomposed => "decomposed",
            Outcome::Failed(_) => "failed",
            Outcome::Unsupported => "unsupported",
        };
        let e = by.entry((s.kind, o)).or_default();
        e.0 += 1;
        e.1 += s.len as u64;
        e.2 += s.plain;
    }
    for ((k, o), (n, len, plain)) in by {
        println!(
            "  {k:?} {o}: {n}, {} compressed, {} plain",
            mib(len),
            mib(plain)
        );
    }
    let mut failures: BTreeMap<String, u32> = BTreeMap::new();
    for s in &d.streams {
        if let Outcome::Failed(e) = &s.outcome {
            *failures.entry(format!("{:?}: {e}", s.kind)).or_default() += 1;
        }
    }
    for (e, n) in failures {
        println!("  failure ×{n}: {e}");
    }
    Ok((input, d))
}

/// Content-defined chunks of each piece, cut separately as a store would cut the
/// leaves of one file.
fn chunks<'a>(pieces: impl IntoIterator<Item = &'a [u8]>, cdc: &Cdc) -> Vec<(Vec<u8>, &'a [u8])> {
    let mut v = Vec::new();
    for p in pieces {
        for c in fastcdc::v2020::FastCDC::new(p, cdc.min, cdc.avg, cdc.max) {
            let data = p.get(c.offset..c.offset + c.length).unwrap_or_default();
            v.push((Sha256::digest(data).to_vec(), data));
        }
    }
    v
}

/// The bytes the registry stores for a chunk: one zstd-codec frame, or the chunk itself.
fn stored(data: &[u8]) -> u64 {
    let mut frame = Vec::new();
    zstd_codec::Encoder::new(zstd_codec::Level::Fast).compress(data, &mut frame);
    frame.len().min(data.len()) as u64
}

/// The bytes a store keeps for the chunks of `new` that `old` lacks, each compressed
/// as one zstd-codec frame as the registry stores it.
fn added(old: &[(Vec<u8>, &[u8])], new: &[(Vec<u8>, &[u8])]) -> (u64, u64) {
    let have: HashSet<&[u8]> = old.iter().map(|(d, _)| d.as_slice()).collect();
    let mut seen = HashSet::new();
    let (mut raw, mut kept) = (0u64, 0u64);
    for (d, data) in new {
        if have.contains(d.as_slice()) || !seen.insert(d.as_slice()) {
            continue;
        }
        raw += data.len() as u64;
        kept += stored(data);
    }
    (raw, kept)
}

fn measure(old: &str, new: &str, cdc: &Cdc, limits: &Limits) -> Result<()> {
    let (old_in, old_d) = load(old, limits)?;
    let (new_in, new_d) = load(new, limits)?;
    let total = new_in.len() as u64;

    let (raw_new, raw_stored) = added(
        &chunks([old_in.as_slice()], cdc),
        &chunks([new_in.as_slice()], cdc),
    );
    let old_leaves = chunks(old_d.leaves.iter().map(Vec::as_slice), cdc);
    let new_leaves = chunks(new_d.leaves.iter().map(Vec::as_slice), cdc);
    let (dec_new, dec_stored) = added(&old_leaves, &new_leaves);
    let recipe = new_d.recipe.to_bytes();
    let mut frame = Vec::new();
    zstd_codec::Encoder::new(zstd_codec::Level::Fast).compress(&recipe, &mut frame);
    let recipe_stored = frame.len().min(recipe.len()) as u64;

    println!("\n{new} after {old} ({} new):", mib(total));
    println!(
        "  as is:      {} of new chunks, {} stored",
        mib(raw_new),
        mib(raw_stored)
    );
    println!(
        "  decomposed: {} of new leaf chunks, {} stored + {} recipe = {}",
        mib(dec_new),
        mib(dec_stored),
        mib(recipe_stored),
        mib(dec_stored + recipe_stored)
    );
    let saved = raw_stored as f64 - (dec_stored + recipe_stored) as f64;
    println!(
        "  saved: {} ({:.1} % of what is stored as is)",
        mib(saved.max(0.0) as u64),
        100.0 * saved / raw_stored.max(1) as f64
    );

    // The same, keeping whole the streams whose content the store mostly lacks.
    let have: HashSet<Vec<u8>> = old_leaves.iter().map(|(d, _)| d.clone()).collect();
    let mut cost = |b: &[u8]| -> u64 {
        chunks([b], cdc)
            .iter()
            .filter(|(d, _)| !have.contains(d))
            .map(|(_, data)| stored(data))
            .sum()
    };
    let t = Instant::now();
    let (pruned_d, pruned) = prune(new_d, &mut cost);
    let took = t.elapsed();
    let mut out = Vec::with_capacity(new_in.len());
    rebuild(&pruned_d.recipe.root, &pruned_d.leaves, &mut out).context("rebuilding")?;
    if out != new_in {
        bail!("{new}: the pruned rebuild differs from the input");
    }
    let pruned_leaves = chunks(pruned_d.leaves.iter().map(Vec::as_slice), cdc);
    let (pr_new, pr_stored) = added(&old_leaves, &pruned_leaves);
    let recipe = pruned_d.recipe.to_bytes();
    let mut frame = Vec::new();
    zstd_codec::Encoder::new(zstd_codec::Level::Fast).compress(&recipe, &mut frame);
    let pr_recipe = frame.len().min(recipe.len()) as u64;
    println!(
        "  pruned:     {} streams kept whole ({}) in {took:.1?}; {} of new leaf chunks, {} stored + {} recipe = {}",
        pruned.streams,
        mib(pruned.bytes),
        mib(pr_new),
        mib(pr_stored),
        mib(pr_recipe),
        mib(pr_stored + pr_recipe)
    );
    let saved = raw_stored as f64 - (pr_stored + pr_recipe) as f64;
    println!(
        "  saved:      {} ({:.1} % of what is stored as is)",
        mib(saved.max(0.0) as u64),
        100.0 * saved / raw_stored.max(1) as f64
    );
    Ok(())
}
