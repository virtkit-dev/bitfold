# Coding Guidelines

## General Conventions

- Small, surgical diffs. Preserve existing style in untouched code.
- Extend patterns already present rather than inventing new ones.
- Validate assumptions by inspecting files before large changes.
- Do not mass-format unrelated files.
- Prefer the standard library over new dependencies.
- Describe current behavior and explain design decisions in comments and tests.
  Put change history in commit messages. Wrap prose at 90 columns.
- Never link libzstd outside tests; keep liblzma optional. Test both default and
  feature-free builds.
  Differential tests use C zlib even with default features disabled.
- Verify each encoder against the input and check the assembled recipe. Bump
  `recipe::VERSION` when the format or an encoder profile's output changes.
  Cite the original C functions in encoder ports.

## Formatting Requirements

Generated code **must** pass the checks in `.github/workflows/quality.yml`:

| Check | Command |
|-------|---------|
| Format | `cargo fmt --all -- --check` |
| Lint | `cargo clippy --locked --all-targets -- -D warnings` |
| Minimal | `cargo clippy --locked --all-targets --no-default-features -- -D warnings` |

## Rust Conventions

- Give each module one responsibility and avoid cyclic dependencies.
- Search for all callers when changing a signature and update them together.
- Use `Result` with custom error enums. Validate external inputs early.
- Use inline interpolation in format macros, as in `write!(f, "Error: {key}")`.
- Treat files, recipes and leaves as untrusted. Avoid panics from indexing,
  casts, `unwrap` and `expect`. Use `?`, `.get()`, `checked_*` and `TryFrom`.
- Propagate errors. Explain why any discarded `Result` is safe to ignore.
- Keep binary data in `&[u8]` or `Vec<u8>`. Write it with `Write::write_all`.
- Deterministic seeds for property/fuzz tests. Co-locate fast unit tests.
- Measure before optimizing; document benchmark context when micro-optimizing.
