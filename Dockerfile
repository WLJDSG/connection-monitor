# syntax=docker/dockerfile:1

FROM rust:1-slim-bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates tzdata openssh-client curl \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /app /data \
    && chown 65532:65532 /data

WORKDIR /app
COPY --from=builder /build/target/release/flow /usr/local/bin/flow
COPY web/ /app/web/
RUN chmod 0755 /usr/local/bin/flow /app /app/web && chmod 0644 /app/web/*

USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/flow"]
CMD ["monitor"]
