# Test-only image: build the actual verifier-server from the complete workspace.
# The repository Dockerfile copies a subset of workspace members and currently
# omits bench-mobile, so it cannot resolve this checkout's Cargo workspace.
FROM rust:1.85-alpine AS builder

RUN apk add --no-cache musl-dev pkgconfig libressl-dev git
WORKDIR /rust-app
COPY Cargo.toml Cargo.lock rust-toolchain.toml rustfmt.toml ./
COPY bench-mobile/ ./bench-mobile/
COPY provekit/ ./provekit/
COPY skyscraper/ ./skyscraper/
COPY tooling/ ./tooling/
COPY ntt/ ./ntt/
COPY poseidon2/ ./poseidon2/
COPY playground/passport-input-gen/ ./playground/passport-input-gen/

ENV OPENSSL_STATIC=1
ENV OPENSSL_LIB_DIR=/usr/lib
ENV OPENSSL_INCLUDE_DIR=/usr/include
RUN cargo build --profile release-fast --bin verifier-server

FROM alpine:latest
RUN apk add --no-cache ca-certificates wget
WORKDIR /app
COPY --from=builder /rust-app/target/release-fast/verifier-server ./verifier-server
RUN mkdir -p /app/artifacts && chmod +x /app/verifier-server \
    && addgroup -g 1001 -S appgroup \
    && adduser -u 1001 -S appuser -G appgroup \
    && chown -R appuser:appgroup /app
USER appuser
EXPOSE 3000
ENV RUST_LOG=info
ENV RUST_BACKTRACE=1
CMD ["./verifier-server"]
