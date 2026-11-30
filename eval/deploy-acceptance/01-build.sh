#!/usr/bin/env bash
# Build the release image and record a minimal SBOM (module inventory + image id).
# PENDING VPS when docker is absent. Exit 77 = prerequisite missing.
set -euo pipefail
cd "$(dirname "$0")/../.."
VERSION=${VERSION:-2.10.0}
OUT=${OUT:-deploy-acceptance-out}
mkdir -p "$OUT"

if ! command -v docker >/dev/null 2>&1; then
  echo "SKIP: docker not installed; image build is PENDING VPS"
  exit 77
fi

IMAGE="agentharbor:$VERSION"
docker build -t "$IMAGE" . | tee "$OUT/build.log"
DIGEST=$(docker image inspect "$IMAGE" --format '{{.Id}}')
GO_VERSION=$(go version 2>/dev/null || echo unknown)

# SBOM-lite: exact module inventory plus go.sum and image digest. This is not a
# full SPDX document; it is enough to reproduce and diff dependencies.
go list -m all > "$OUT/modules.txt"
sha256sum go.sum > "$OUT/go.sum.sha256"
{
  printf '{"image":"%s","digest":"%s","go":"%s","modules":"modules.txt","go_sum_sha256":"' \
    "$IMAGE" "$DIGEST" "$GO_VERSION"
  cut -d' ' -f1 "$OUT/go.sum.sha256"
  printf '"}\n'
} > "$OUT/image-manifest.json"
cat "$OUT/image-manifest.json"
