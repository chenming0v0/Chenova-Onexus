# SPDX-License-Identifier: AGPL-3.0-only
FROM rust:1.100.1-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang pkg-config libssl-dev && apt-get clean
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY server ./server
COPY tui ./tui
COPY webui ./webui
COPY openapi.yaml ./
COPY deploy/d1/schema.sql ./deploy/d1/schema.sql
RUN cargo build --locked --release -p onexus-server

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && apt-get clean \
    && groupadd --gid 10001 onexus && useradd --uid 10001 --gid onexus --no-create-home onexus \
    && install -d -m 700 -o onexus -g onexus /var/lib/onexus
COPY --from=build /src/target/release/onexus-server /usr/local/bin/onexus-server
COPY --chmod=755 deploy/entrypoint.sh /usr/local/bin/onexus-entrypoint
USER 10001:10001
VOLUME ["/var/lib/onexus"]
EXPOSE 8443/tcp
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 CMD curl --fail --silent --insecure https://127.0.0.1:8443/v0/health || exit 1
ENTRYPOINT ["onexus-entrypoint"]
