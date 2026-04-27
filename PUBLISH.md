# Publishing dragoon to crates.io

The rename from `re-*` to `dragoon-*` is complete and dry-run verified.
The actual `cargo publish` commands are intentionally NOT run by the
agent — they need your crates.io token and they're irreversible (versions
can only be `yank`-ed, never deleted, and crate names are permanent).

## Pre-flight checklist (already done)

- [x] All crate names confirmed available on crates.io
      (`dragoon-{proto,server,worker,ctl,testkit}` — verified via the
      `https://crates.io/api/v1/crates/<name>` 404 probe)
- [x] Workspace layout uses `dragoon-*` everywhere (Rust modules,
      Cargo.toml, binaries, fixtures, skills, README)
- [x] Workspace `[workspace.package]` carries `homepage`, `repository`,
      `readme`, `keywords`, `categories` so each sub-crate inherits them
- [x] Per-crate `description` fields filled (crates.io rejects publish
      without one)
- [x] Every inter-workspace path-dep also carries `version = "0.1"` so
      the published manifest can resolve once the dep is on crates.io
- [x] `LICENSE-MIT` and `LICENSE-APACHE` present at the repo root
      (matching the dual-license declaration `MIT OR Apache-2.0`)
- [x] `cargo build --workspace` clean
- [x] `cargo clippy --workspace --all-targets -- -D warnings` clean
- [x] `cargo test --workspace` — 120/120 green
- [x] `cargo publish --dry-run -p dragoon-proto` succeeds
      (packs 20 files, ~120 KiB; verifies via re-compile)

## What you do — step by step

### 1. Authenticate

If `~/.cargo/credentials.toml` doesn't already have a token, get one
from <https://crates.io/me> and run:

```bash
cargo login <YOUR_TOKEN>
```

### 2. Verify the repo URL is what you actually own

`Cargo.toml` declares:

```toml
homepage      = "https://github.com/cydia2001/dragoon"
repository    = "https://github.com/cydia2001/dragoon"
documentation = "https://docs.rs/dragoon-proto"
```

If your GitHub repo lives at a different path, edit
[`Cargo.toml`](Cargo.toml) and re-run `cargo publish --dry-run -p dragoon-proto`.

### 3. Publish in dependency order

The dependency graph is:

```
dragoon-proto                       (no inter-workspace deps; publish FIRST)
   └─ dragoon-testkit               (depends on proto only)
   ├─ dragoon-server                (depends on proto)
   ├─ dragoon-worker                (depends on proto)
   └─ dragoon-ctl                   (depends on proto)
```

Run, in order, waiting ~30 s after each one for the crates.io index to
propagate:

```bash
cd <repo-root>

# 1. proto first — has zero inter-workspace deps
cargo publish -p dragoon-proto

# wait for index propagation (cargo will refuse to verify the next one
# until proto v0.1.0 is visible)
sleep 60

# 2. testkit next — only depends on proto
cargo publish -p dragoon-testkit

sleep 30

# 3. the three binary crates can publish in parallel — they each only
#    depend on proto + testkit. Doing them sequentially is safe.
cargo publish -p dragoon-server
cargo publish -p dragoon-worker
cargo publish -p dragoon-ctl
```

If any step errors with `the api token is invalid`, redo step 1.

If a step errors with `crate <NAME> v0.1.0 is already uploaded`, that
specific crate is already live — skip it and continue.

### 4. Verify

```bash
# Clean install from crates.io into a fresh location
cargo install dragoon-server dragoon-worker dragoon-ctl
dragoon-server --version
dragoon-worker --version
dragoon-ctl --version

# Browse the published pages
xdg-open https://crates.io/crates/dragoon-proto
xdg-open https://crates.io/crates/dragoon-server
xdg-open https://crates.io/crates/dragoon-worker
xdg-open https://crates.io/crates/dragoon-ctl
xdg-open https://crates.io/crates/dragoon-testkit
```

`docs.rs` will build documentation for each crate within ~5–10 minutes
of publish.

## Yank protocol (if something is wrong)

If a v0.1.0 needs withdrawing within minutes of publish:

```bash
cargo yank --version 0.1.0 dragoon-<crate>
```

This stops new dependency resolutions from selecting it; existing
`Cargo.lock` files keep working. Yank is reversible
(`cargo yank --version 0.1.0 --undo dragoon-<crate>`).

## Known caveats baked into the publish

- `dragoon-proto`'s integration tests under `tests/*_parity.rs` reference
  fixtures at `../../fixtures/` which are NOT included in the published
  crate (cargo doesn't pack files outside the crate dir). `cargo test`
  on a clean install will fail those four tests — they only work inside
  the source workspace. This matches how many other Rust projects ship
  their fixture tests; it doesn't affect *users* of the library.

- The pre-existing `caster` crate (mihaigalos/caster v0.3.0, "publish
  stdout via http", 2022) is unrelated; we picked a different name.
