FROM rust:1.100-slim-trixie@sha256:3b199fd6db7d709274df56565b8f4003f9e30d7bfcff9d53148c86053b7855e2 AS build
ARG TARGET_CPU=x86-64-v2
ENV RUSTUP_TOOLCHAIN=1.100.0 \
    SQLX_OFFLINE=true \
    CARGO_INCREMENTAL=0 \
    RUSTFLAGS="-C target-cpu=${TARGET_CPU}"
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo fetch --locked
RUN --network=none \
    --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --offline -p server \
    && cp target/release/server /server

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
COPY --from=build /server /server
USER nonroot
EXPOSE 8080 9090
ENTRYPOINT ["/server"]
CMD ["serve"]
