# One Go binary, five runtime images. Build one with: docker build --target <name> -t kbx56:<name> .
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY app/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/app .

# The way many images start: a full Debian, curl for the health check, and the apt cleanup one layer too late.
FROM debian:13 AS debian
RUN apt-get update
RUN DEBIAN_FRONTEND=noninteractive apt-get install -y curl ca-certificates
RUN rm -rf /var/lib/apt/lists/*
COPY --from=build /out/app /usr/local/bin/app
HEALTHCHECK --interval=3s --start-period=2s CMD curl -fsS http://127.0.0.1:8080/healthz || exit 1
CMD ["app"]

# The same binary on debian:13-slim, with nothing installed and a non-root user.
FROM debian:13-slim AS slim
COPY --from=build /out/app /usr/local/bin/app
USER 65532:65532
HEALTHCHECK --interval=3s --start-period=2s CMD ["app", "-health"]
CMD ["app"]

# Distroless: no shell, no package manager; the nonroot tag runs as uid 65532.
FROM gcr.io/distroless/static-debian13:nonroot AS distroless
COPY --from=build /out/app /app
HEALTHCHECK --interval=3s --start-period=2s CMD ["/app", "-health"]
ENTRYPOINT ["/app"]

# Chainguard's static image, built on Wolfi; it runs as uid 65532 too.
FROM cgr.dev/chainguard/static:latest AS chainguard
COPY --from=build /out/app /app
HEALTHCHECK --interval=3s --start-period=2s CMD ["/app", "-health"]
ENTRYPOINT ["/app"]

# Nothing but the binary.
FROM scratch AS scratch
COPY --from=build /out/app /app
USER 65532:65532
HEALTHCHECK --interval=3s --start-period=2s CMD ["/app", "-health"]
ENTRYPOINT ["/app"]
