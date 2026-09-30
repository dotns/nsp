# syntax=docker/dockerfile:1.7

# --- Rust build (musl static) ---
FROM rust:1.96.0-alpine AS build
RUN apk add --no-cache musl-dev pkgconfig perl make cmake bash sqlite-static
WORKDIR /src

# Use full source tree and keep Cargo dependencies in BuildKit caches.
COPY Cargo.toml Cargo.lock ./
COPY rust-toolchain.toml ./
COPY .cargo ./.cargo
COPY crates ./crates
COPY migrations ./migrations
COPY ui/dist ./ui/dist

ENV RUSTFLAGS="-C target-feature=+crt-static"
RUN --mount=type=cache,id=nsp-e2e-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=nsp-e2e-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=nsp-e2e-target,target=/src/target-cache,sharing=locked \
    rustup target add x86_64-unknown-linux-musl \
 && CARGO_TARGET_DIR=/src/target-cache cargo clean --workspace --release --target x86_64-unknown-linux-musl \
 && CARGO_TARGET_DIR=/src/target-cache cargo build --release --target x86_64-unknown-linux-musl -p nsp \
 && mkdir -p target/x86_64-unknown-linux-musl/release \
 && cp /src/target-cache/x86_64-unknown-linux-musl/release/nsp target/x86_64-unknown-linux-musl/release/nsp \
 && strip target/x86_64-unknown-linux-musl/release/nsp

# --- Final image ---
FROM alpine:3.20
RUN apk add --no-cache iproute2 iptables ipset ca-certificates tini wireguard-tools \
 && addgroup -S nsp && adduser -S -G nsp -H -D nsp \
 && mkdir -p /work/data /etc/nsp \
 && chown -R nsp:nsp /work
COPY --from=build /src/target/x86_64-unknown-linux-musl/release/nsp /usr/local/bin/nsp

ENV NSP_DB=/work/data/proxy.db \
    NSP_WORK_DIR=/work \
    NSP_JSON_LOGS=true \
    RUST_LOG=info

EXPOSE 80 443 4433 4433/udp 51820/udp
VOLUME ["/work"]

ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/nsp"]
CMD ["serve"]
