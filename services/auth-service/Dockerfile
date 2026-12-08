# Build context: repository root (docker-compose `context: .`).
FROM rust:1-bookworm AS build
WORKDIR /src
# Cache dependencies separately from our sources.
COPY services/auth-service/Cargo.toml services/auth-service/Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs && cargo build --release --locked && rm -rf src
COPY services/auth-service/src ./src
COPY services/auth-service/migrations ./migrations
RUN touch src/main.rs && cargo build --release --locked

FROM debian:bookworm-slim
# libssl3: webauthn-rs (passkeys) links OpenSSL.
RUN apt-get update && apt-get install -y --no-install-recommends libssl3 ca-certificates && rm -rf /var/lib/apt/lists/*
RUN groupadd --gid 10001 lokoon && useradd --uid 10001 --gid lokoon --shell /bin/false lokoon
COPY --from=build /src/target/release/lokoon-auth-service /usr/local/bin/lokoon-auth-service
USER lokoon
EXPOSE 8005
HEALTHCHECK --interval=10s --timeout=5s --retries=10 CMD ["lokoon-auth-service", "healthcheck"]
# Embedded sqlx migrations run on start under an advisory lock, so replicas can start together.
CMD ["lokoon-auth-service"]
