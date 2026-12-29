FROM golang:1.26-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY pkg/ pkg/
COPY services/connector/ services/connector/
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/connector ./services/connector/cmd/connector && \
    mkdir -p /rootfs/var/lib/timedgate-certs /rootfs/var/run/guac-ts && \
    chown 65532:65532 /rootfs/var/lib/timedgate-certs && \
    chmod 0700 /rootfs/var/lib/timedgate-certs && \
    chown 65532:1000 /rootfs/var/run/guac-ts && \
    chmod 0770 /rootfs/var/run/guac-ts

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=builder /out/connector /connector
COPY --from=builder --chown=65532:65532 --chmod=0700 /rootfs/var/lib/timedgate-certs /var/lib/timedgate-certs
COPY --from=builder --chown=65532:1000 --chmod=0770 /rootfs/var/run/guac-ts /var/run/guac-ts
USER 65532:1000
ENTRYPOINT ["/connector"]
