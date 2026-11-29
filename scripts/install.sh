#!/usr/bin/env sh
set -eu

PLUGIN_DIR="${HELM_PLUGIN_DIR:-$(cd "$(dirname "$0")/.." && pwd)}"
BIN_DIR="${PLUGIN_DIR}/bin"
VERSION="$(sed -n 's/^version:[[:space:]]*"\?\([^"]*\)"\?$/\1/p' "${PLUGIN_DIR}/plugin.yaml" | head -n 1)"
VERSION="${VERSION:-0.1.0}"

mkdir -p "${BIN_DIR}"

if command -v go >/dev/null 2>&1 && [ -f "${PLUGIN_DIR}/go.mod" ]; then
  echo "Building helm-seal ${VERSION} from source..."
  (
    cd "${PLUGIN_DIR}"
    go build -trimpath -ldflags "-s -w -X github.com/schraax/helm-seal/internal/cli.Version=${VERSION}" \
      -o "${BIN_DIR}/helm-seal" ./cmd/helm-seal
  )
  echo "helm-seal installed successfully to ${BIN_DIR}/helm-seal"
  exit 0
fi

echo "Error: Go toolchain not found and no prebuilt binary is available." >&2
echo "Install Go (https://go.dev/dl/) and re-run 'helm plugin install' or build bin/helm-seal manually." >&2
exit 1
