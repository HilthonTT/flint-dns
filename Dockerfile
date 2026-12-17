# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p flintdns && \
    cp target/release/flintdns /flintdns

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /flintdns /usr/local/bin/flintdns
COPY config /etc/flintdns
# The default config listens on 2053 so the image can run as non-root:
#   docker run -p 53:2053/udp -p 53:2053/tcp ghcr.io/<owner>/flintdns
EXPOSE 2053/udp 2053/tcp
USER nonroot
ENTRYPOINT ["/usr/local/bin/flintdns", "--config", "/etc/flintdns/flintdns.toml"]
