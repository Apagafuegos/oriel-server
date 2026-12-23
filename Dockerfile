# syntax=docker/dockerfile:1
#
# pk-server multi-stage build.
#
# Stage 1 compiles a static-ish release binary against aws-lc-sys (needs cmake +
# clang). Dependencies are built once against a stub crate so that source-only
# changes do not invalidate the dependency layer.
# Stage 2 ships the binary on distroless (glibc, no shell, no package manager).

# ---------- Stage 1: builder ----------
FROM rust:1.99.1-bookworm AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake clang \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Dependency-caching layer: build with stub sources, keyed on the manifests.
COPY Cargo.toml Cargo.lock ./
COPY migrations ./migrations
RUN mkdir -p src \
    && printf 'fn main() {}\n' > src/main.rs \
    && printf '\n' > src/lib.rs \
    && cargo build --release --locked --bin pk-server \
    && rm -rf src

# Real sources.
COPY src ./src
RUN touch src/main.rs src/lib.rs \
    && cargo build --release --locked --bin pk-server \
    && mkdir /data

# ---------- Stage 2: runtime ----------
FROM gcr.io/distroless/cc-debian12:nonroot

USER nonroot:nonroot

COPY --from=builder /app/target/release/pk-server /usr/local/bin/pk-server

# A new volume takes over the owner of this directory. Without it, only root could write there.
COPY --from=builder --chown=nonroot:nonroot /data /data
VOLUME ["/data"]
EXPOSE 8443

ENV PK_DATA_DIR=/data \
    PK_DATABASE_URL=sqlite:///data/pk.db?mode=rwc

ENTRYPOINT ["/usr/local/bin/pk-server"]
