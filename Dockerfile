FROM rust:1.86-slim AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
RUN cargo build --release

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /src/target/release/fwdi-deployments-operator /usr/local/bin/fwdi-deployments-operator
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/fwdi-deployments-operator"]
