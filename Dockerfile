# syntax=docker/dockerfile:1
FROM golang:1.27.4-trixie AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/certrelay ./cmd/certrelay

# static, with CA certificates and tzdata, runs as uid 65532
FROM gcr.io/distroless/static-debian13:nonroot
ARG VERSION=dev
LABEL org.opencontainers.image.title="certrelay" \
      org.opencontainers.image.description="Obtains certificates (ACME DNS-01), pushes them over SSH to the hosts that use them, checks they are served" \
      org.opencontainers.image.source="https://gitlab.sw-servers.net/swenske/certrelay" \
      org.opencontainers.image.licenses="GPL-3.0-or-later" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=build /out/certrelay /usr/local/bin/certrelay
ENV CERTRELAY_CONFIG=/etc/certrelay/config.yaml
VOLUME ["/var/lib/certrelay"]
EXPOSE 8443
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/certrelay"]
CMD ["serve"]
