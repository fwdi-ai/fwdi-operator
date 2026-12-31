FROM rust:1-slim-trixie AS builder
WORKDIR /src
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM gcr.io/distroless/cc-debian13:nonroot
LABEL org.opencontainers.image.source="https://github.com/fwdi-ai/fwdi-operator" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.title="fwdi-deployments-operator" \
      org.opencontainers.image.description="Official Kubernetes Operator for Forward Intelligence ModelDeployments"
COPY --from=builder /src/target/release/fwdi-deployments-operator /usr/local/bin/fwdi-deployments-operator
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/fwdi-deployments-operator"]
