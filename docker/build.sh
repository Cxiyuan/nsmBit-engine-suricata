#!/usr/bin/env bash
# Build the two nsmBit engine-suricata images.  Run only in CI or on a machine
# explicitly allowed to build; the agent workflow never runs this locally.
#
# Usage (from the repository root):
#   docker/build.sh
#
# Produces:
#   engine-suricata:8.0.8 / engine-suricata:latest
#   engine-suricata-uploader:8.0.8 / engine-suricata-uploader:latest
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

docker build \
    --file "${ROOT}/Dockerfile" \
    --tag engine-suricata:8.0.8 \
    --tag engine-suricata:latest \
    "${ROOT}"

docker build \
    --file "${ROOT}/Dockerfile.uploader" \
    --tag engine-suricata-uploader:8.0.8 \
    --tag engine-suricata-uploader:latest \
    "${ROOT}"
