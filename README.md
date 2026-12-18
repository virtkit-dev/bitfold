# bitfold

Small edits can change many bytes in a compressed stream. A chunk store can often
reuse more data if it chunks the decoded bytes. `bitfold` splits a file into byte
strings called *leaves* and a *recipe* for rebuilding the original file bit for bit.

## Library

Use the `vk-bitfold` package as `vk_bitfold` in Rust. The example reads a local `.deb`.

`decompose` checks encoder output against the input and verifies how the pieces fit
together. Bytes it cannot unfold stay in leaves or inline in the recipe. Store each
leaf in your chunk store and preserve its index, even if two leaves are identical.

```rust
use vk_bitfold::{decompose, rebuild, recipe::VERSION, Limits, Recipe};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let file = std::fs::read("package.deb")?;
    let d = decompose(&file, &Limits::default());
    let bytes = d.recipe.to_bytes();

    let recipe = Recipe::from_bytes(&bytes)?;
    assert_eq!(recipe.version, VERSION);
    let mut back = Vec::new();
    rebuild(&recipe.root, &d.leaves, &mut back)?;
    assert_eq!(back, file);
    Ok(())
}
```

Recipes use MessagePack (recipe version 5). Check the version yourself before
rebuilding. Keep a build with compatible encoder output and the features used by the
recipe. Verify the rebuilt file against a stored digest. To keep streams whole when
that costs less, call `prune` once on the fresh decomposition before storing it.

## Command line

```
bitfold [--xz] [--max-plain=GIB] analyze FILE…
bitfold [--xz] [--max-plain=GIB] [--cdc=registry|task] measure OLD NEW
```

Run `cargo install --locked --path .` from the repository root. Both commands read
whole files into memory and check the rebuild. Neither writes a recipe or leaves.

- `analyze` reports sizes, timings and stream counts by format and outcome.
- `measure` estimates the extra storage for NEW after OLD, comparing the original
  files, unfolded leaves and pruned leaves. It counts distinct new FastCDC chunks
  plus the new recipe where applicable. Each chunk and recipe costs the smaller of
  its raw size and its size compressed with `zstd-codec` at `Fast`.
- `--cdc=registry` (default) sets minimum, average and maximum chunk sizes to 1, 4
  and 16 MiB. `--cdc=task` uses 256 KiB, 1 MiB and 4 MiB.

## Detection and limits

By default the scanner checks every 512 bytes and immediately after each successful
match. This finds aligned streams inside tar and ISO 9660 images without parsing
those formats. It scans depths 0 through 6, starting at the input, and inlines raw
gaps under 4096 bytes. Unaligned or deeper streams can be missed.

`--max-plain=GIB` sets the decoded size limit in whole GiB (default 16 per stream,
or per image for unfolded VMDK grains). Memory use can exceed this limit. The
library exposes these settings through `Limits`.

- gzip, DEFLATE ZIP entries and zlib streams in PDF objects use
  [preflate](https://github.com/microsoft/preflate-rs). The scanner looks for zlib
  only after a `stream` line ending in a buffer starting with `%PDF-`.
- ar archives (including `.deb`) and stored ZIP entries with a known size are scanned
  recursively. ZIP entries must be unencrypted. ZIP64 sizes are unsupported.
- Zstandard frames use an exact encoder profile when possible, then corrections
  if enabled. Dictionary-dependent frames are unsupported.
- Stream-optimized VMDK images use a Rust port of zlib at levels 1–9. Grains that
  cannot be reproduced at the selected level stay in the recipe verbatim.
- For raw GPT disks and VMDK images, bitfold can group file data by path from
  ext4 extents and single-device btrfs, including through linear LVM volumes.
  Disk images must start at the beginning of a scanned buffer.
- The scanner reports bzip2 and top-level qcow2 as unsupported.

## Cargo features

Both features are enabled by default. zstd needs no C library: frames are rebuilt
directly by one of the four `zstd-codec` profiles (`Fast`, `FastDecode`, `Better`,
`Best`), or else through `reflate`. `--no-default-features` builds the library and
CLI in pure Rust.

- `reflate` enables [zstd-reflate](https://github.com/wallix/zstd-reflate) when no
  direct profile matches. It uses native Rust predictors for libzstd 1.5.4 and 1.5.7
  (levels 3–22 exactly, levels 1–2 with larger corrections) and
  [zstd-codec](https://github.com/wallix/zstd).
- `liblzma` enables xz presets 0–9, including extreme and multithreaded modes.
  Re-encoding can be slow. Opt in at scan time with `--xz` or `Limits::xz`.

## License

Apache-2.0. `src/zlib.rs` is an altered version of zlib. See [NOTICE](NOTICE).
