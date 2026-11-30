# syntax=docker/dockerfile:1.7
FROM golang:1.27.4-bookworm@sha256:b754301872c53d3dff666ec39e3fae971dc6f5ecd5a9b01fdefabbebb0f59901 AS build

ARG TARGETOS=linux
ARG TARGETARCH=amd64
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN mkdir -p /out/data     && touch /out/data/.keep     && CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH        go build -trimpath -buildvcs=false        -ldflags='-s -w -buildid='        -o /out/agentharbor ./cmd/agentharbor

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
WORKDIR /
COPY --from=build --chown=10001:10001 /out/agentharbor /agentharbor
COPY --from=build --chown=10001:10001 /out/data /data
COPY --from=build --chown=10001:10001 /out/data /ai-data
COPY third_party /usr/share/agentharbor/third_party
ENV TRAP_STATE_DIR=/data     HOME=/tmp     SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
USER 10001:10001
EXPOSE 9000 8080 2222 9090 6379 2121 3306 2525 9084
ENTRYPOINT ["/agentharbor"]
CMD ["serve", "control", "--host", "0.0.0.0", "--port", "9000"]
