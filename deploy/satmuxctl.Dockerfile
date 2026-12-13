# satmuxctl: the home-side controller for satmux. DNS for the relay names, the key authority (device
# keys, signed keyring pushes to the home relay, region certificates), cloud relays per region and an
# internal page behind your login proxy. Runs unprivileged on a read-only root filesystem; its data
# (keys) lives on the volume at /data. /app/release is the relay release it puts into cloud VMs.
# The Rust relay for region VMs: static x86_64, from the same tag.
FROM rust:1.85-bookworm AS relay
RUN apt-get update \
 && apt-get install -y --no-install-recommends musl-tools \
 && rm -rf /var/lib/apt/lists/*
COPY rust/ /src/rust/
WORKDIR /src/rust
RUN rustup target add x86_64-unknown-linux-musl \
 && cargo build --locked --release --target x86_64-unknown-linux-musl -p satmux-relay

FROM python:3.13-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl qrencode \
 && rm -rf /var/lib/apt/lists/*
COPY satmuxctl.py starlink.py satmuxctl.html VERSION /app/
COPY scripts/relay-userdata.py /app/relay_userdata.py
COPY satmux.py VERSION /app/release/
COPY --from=relay /src/rust/target/x86_64-unknown-linux-musl/release/satmux-relay /app/release/satmux-relay
COPY deploy/ground-relay.sh deploy/satmux.service deploy/relay-vm.sh deploy/relay-start /app/release/deploy/
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 SATMUX_RELEASE_DIR=/app/release
USER 65534:65534
EXPOSE 8080
ENTRYPOINT ["python3", "/app/satmuxctl.py"]
CMD ["ddns"]
