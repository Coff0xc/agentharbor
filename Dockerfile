# syntax=docker/dockerfile:1.7
FROM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS build

ARG TARGETOS=linux
ARG TARGETARCH=amd64
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN mkdir -p /out/data     && touch /out/data/.keep     && CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH        go build -trimpath -buildvcs=false        -ldflags='-s -w -buildid='        -o /out/sahara ./cmd/sahara

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
WORKDIR /
COPY --from=build --chown=10001:10001 /out/sahara /sahara
COPY --from=build --chown=10001:10001 /out/data /data
COPY --from=build --chown=10001:10001 /out/data /ai-data
COPY third_party /usr/share/sahara/third_party
ENV TRAP_STATE_DIR=/data     HOME=/tmp     SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
USER 10001:10001
EXPOSE 9000 8080 2222 9090 6379 2121 3306 2525 9084
ENTRYPOINT ["/sahara"]
CMD ["serve", "control", "--host", "0.0.0.0", "--port", "9000"]
