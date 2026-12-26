# Builds one static binary. Beside it the image holds only what it reads: the
# certificates for HTTPS and the list of MAC vendors.
FROM rust:1-slim AS build

# The list comes with udev, which itself is not needed.
RUN set -eu; \
    apt-get update -q; \
    cd "$(mktemp -d)"; \
    apt-get download -q udev; \
    dpkg-deb -x udev_*.deb .; \
    install -Dm644 "$(find . -name 20-OUI.hwdb)" /image/usr/lib/udev/hwdb.d/20-OUI.hwdb; \
    install -Dm644 /etc/ssl/certs/ca-certificates.crt /image/etc/ssl/certs/ca-certificates.crt

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
# The target has to be spelled out: without --target, cargo applies RUSTFLAGS to
# build scripts and proc macros too, and those cannot be linked statically.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    set -eu; \
    target="$(rustc -vV | sed -n 's/^host: //p')"; \
    RUSTFLAGS="-C target-feature=+crt-static" \
        cargo build --release --locked --target "$target"; \
    install -Dm755 "target/$target/release/netpulse" /image/netpulse

FROM scratch
COPY --from=build /image /
# The only place it writes to. Mount a volume there to keep the history.
ENV STATE_DIRECTORY=/var/lib/netpulse
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --start-interval=1s \
    CMD ["/netpulse", "health"]
ENTRYPOINT ["/netpulse"]
