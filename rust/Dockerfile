# Build image for the Rust workspace: the pinned nightly (rust-toolchain.toml) with the standard
# library sources for the travel router target, zig as its cross linker.
FROM rust:1.85-bookworm
RUN rustup toolchain install nightly-2026-11-15 --profile minimal --component rust-src,clippy,rustfmt \
 && rustup default nightly-2026-11-15 \
 && rustup target add x86_64-unknown-linux-musl
RUN curl -sSL https://ziglang.org/download/0.13.0/zig-linux-x86_64-0.13.0.tar.xz | tar -xJ -C /opt \
 && ln -s /opt/zig-linux-x86_64-0.13.0/zig /usr/local/bin/zig
RUN cargo install cargo-zigbuild --version 0.19.8 --locked
# Windows (make windows): the GNU target with mingw-w64 as its linker
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends gcc-mingw-w64-x86-64 zip \
 && rm -rf /var/lib/apt/lists/* && rustup target add x86_64-pc-windows-gnu
