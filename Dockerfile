FROM rust:1.98-bookworm@sha256:93ce27a88655056a51dbdd8f5f2d7ddc071c7b0070fb288a37b5a285fc83971e AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY migrations migrations
RUN cargo build --locked --release --bin signet \
    && cargo build --locked --release --features import --bin signet-import

FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
LABEL org.opencontainers.image.title="Signet" \
      org.opencontainers.image.description="Owner-controlled A2A 1.0 Wallet Agent and portable did:webvh credential vault" \
      org.opencontainers.image.source="https://github.com/CognicellAI/signet" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /build/target/release/signet /usr/local/bin/signet
COPY --from=build /build/target/release/signet-import /usr/local/bin/signet-import
USER 65532:65532
ENTRYPOINT ["signet"]
