# Cache Cargo dependencies in the end-to-end image build

- **status**: completed
- **priority**: P1
- **owner**: (assigned)
- **createdAt**: 2026-09-29 13:23

## Description

Reuse Cargo dependency artifacts across root Dockerfile builds while rebuilding workspace packages on every build. Confirm that a changed source string is present in the rebuilt binary and absent after reverting the change.

## ActiveForm

Cargo dependencies are cached while workspace crates are rebuilt for every image build.

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Investigation and proposal

The root Dockerfile compiled the release binary with no persistent Cargo target or download cache. A source change caused the image build to compile dependencies again. The runner invokes this Dockerfile through BuildKit.

Mount stable BuildKit caches for Cargo registry, git, and target artifacts. Clean workspace release artifacts before each build, leaving dependency artifacts cached. Copy the finished binary from the cache mount into the existing build-stage path before the step ends. The runtime stage remains unchanged.

## Acceptance results

The structural check failed before the Dockerfile change with `FAIL cache build: missing id=nsp-e2e-cargo-registry,target=/usr/local/cargo/registry` (`failing-first.log`), then passed after the change. Its script was kept outside the repository.

Three `docker build --progress=plain -f Dockerfile -t nsp-cache-check:<suffix> .` runs completed successfully. BuildKit reported the following release compile durations:

| Build | Suffix | Release compile | Binary SHA-256 | Source marker |
| --- | --- | --- | --- | --- |
| Initial | `baseline` | 6m 36s | `d28d36199808278f8523613afb2b9342bd2c011517f926b773f327f44c42cf8e` | absent |
| Changed source | `marker` | 2m 49s | `c21950f7b01e22e62dd06a5b189efdc393f463f633013feaf045e4873fbd8cb0` | present |
| Restored source | `restored` | 2m 46s | `8fa968e022dd73051070bdc5b83cb219320fc33a054b2a0f368aa6a43e89a9d8` | absent |

The second build temporarily changed the `nsp starting` string in `crates/nsp/src/main.rs:71` to include `NSP_CACHE_PROBE_20260929`. The binary check read `/usr/local/bin/nsp` from each image. The exact original source line was restored before the third build and before the commit; `git diff --exit-code -- crates/nsp/src/main.rs` passed.

The full self-check passed after the latest upstream sync: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --all-features --locked`, `bun run typecheck`, `bun run lint`, and `bun run test`. UI tests passed in 15 files with 62 tests.
