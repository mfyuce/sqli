# syntax=docker/dockerfile:1.7

############################
# Stage 1: Rust builder
############################
FROM --platform=$BUILDPLATFORM rust:1.91-bookworm AS build
ARG BIN_NAME=grafana-sql-hash-populator
ARG CRATE_PATH=.
# set to subdir if not at repo root, e.g. crates/populator
ARG TARGETARCH
ARG TARGETOS
ENV CARGO_TERM_COLOR=always

# The toolchain comes from the base image tag. Newer stable releases fail to compile sqlx 0.7.4.

# Native deps + protoc
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config libssl-dev git ca-certificates protobuf-compiler libprotobuf-dev \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy manifest first for better layer caching
COPY Cargo.toml Cargo.lock* ${CRATE_PATH}/Cargo.toml
# If workspace, also copy top-level Cargo.toml then each member’s Cargo.toml as needed.

# Copy sources
COPY . .

# Sanity check protoc
RUN which protoc && protoc --version
ENV PROTOC=/usr/bin/protoc

# Build only the intended binary (avoids surprises with different package/bin names)
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo build --release --manifest-path ${CRATE_PATH}/Cargo.toml --bin ${BIN_NAME}

# Prove the binary exists (fail early if not)
RUN ls -lah ${CRATE_PATH}/target/release/ && \
    test -x ${CRATE_PATH}/target/release/${BIN_NAME}

############################
# Stage 2: Slim runtime
############################
FROM debian:bookworm-slim AS runtime
WORKDIR /app

# Copy the compiled binary from the same build stage
ARG BIN_NAME=grafana-sql-hash-populator
ARG CRATE_PATH=.
COPY --from=build /app/${CRATE_PATH}/target/release/${BIN_NAME} /app/${BIN_NAME}
RUN chmod +x /app/${BIN_NAME}

# (optional) minimal updates; avoid interactive dist-upgrade
RUN apt-get update && apt-get -y upgrade && rm -rf /var/lib/apt/lists/*

# Default command
CMD ["/app/grafana-sql-hash-populator"]
