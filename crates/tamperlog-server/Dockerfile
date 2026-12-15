# Build from the repository root:
#   docker build -f crates/tamperlog-server/Dockerfile -t tamperlog-server .
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p tamperlog-server \
 && cp target/release/tamperlog-server /tamperlog-server \
 && mkdir /anchors

# A static binary on an empty image, run as an unprivileged user.
FROM scratch
COPY --from=build /tamperlog-server /tamperlog-server
# Mount point for an anchors file; owned by the server user.
COPY --from=build --chown=65532:65532 /anchors /anchors
USER 65532:65532
ENV TAMPERLOG_BIND=0.0.0.0:8080
EXPOSE 8080
ENTRYPOINT ["/tamperlog-server"]
