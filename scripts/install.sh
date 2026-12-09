#!/bin/sh
set -eu

REPO="MrZeack/lok"
BIN_NAME="lok"
INSTALL_DIR="${LOK_INSTALL_DIR:-}"
VERSION="${LOK_VERSION:-}"
REQUIRE_ATTESTATION="${LOK_REQUIRE_ATTESTATION:-0}"

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "error: required command '$1' not found" >&2
    exit 1
  fi
}

need_cmd curl
need_cmd tar

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$OS" in
  darwin|linux) ;;
  *)
    echo "error: unsupported OS '$OS' (download Windows binaries from GitHub Releases)" >&2
    exit 1
    ;;
esac

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *)
    echo "error: unsupported architecture '$ARCH'" >&2
    exit 1
    ;;
esac

if [ -z "$VERSION" ]; then
  TAG="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
    | head -n 1)"
  if [ -z "$TAG" ]; then
    echo "error: could not determine latest release tag from GitHub" >&2
    exit 1
  fi
  VERSION="${TAG#v}"
else
  VERSION="${VERSION#v}"
  TAG="v${VERSION}"
fi

ARCHIVE="${BIN_NAME}-${VERSION}-${OS}-${ARCH}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading ${ARCHIVE} (${TAG})..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS" -o "${TMP_DIR}/SHA256SUMS"

EXPECTED="$(awk -v file="$ARCHIVE" '$2 == file { print $1 }' "${TMP_DIR}/SHA256SUMS")"
if [ -z "$EXPECTED" ]; then
  echo "error: checksum for ${ARCHIVE} not found in SHA256SUMS" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{ print $1 }')"
else
  echo "error: neither sha256sum nor shasum found to verify checksum" >&2
  exit 1
fi

if [ "$EXPECTED" != "$ACTUAL" ]; then
  echo "error: SHA256 mismatch for ${ARCHIVE}" >&2
  echo "  expected: ${EXPECTED}" >&2
  echo "  actual:   ${ACTUAL}" >&2
  exit 1
fi

# SHA256SUMS comes from the same release, so it only detects corruption; the build
# provenance attestation proves the archive was built by this repository's workflow.
if command -v gh >/dev/null 2>&1; then
  if ! gh attestation verify "${TMP_DIR}/${ARCHIVE}" --repo "$REPO" >/dev/null; then
    echo "error: build provenance attestation verification failed for ${ARCHIVE}" >&2
    exit 1
  fi
  echo "Verified build provenance attestation."
elif [ "$REQUIRE_ATTESTATION" = "1" ]; then
  echo "error: LOK_REQUIRE_ATTESTATION=1 but 'gh' is not installed to verify provenance" >&2
  exit 1
else
  echo "warning: 'gh' not found; skipped build provenance verification (only SHA-256 checked)" >&2
fi

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}"

if [ -z "$INSTALL_DIR" ]; then
  if [ "$(id -u)" -eq 0 ]; then
    INSTALL_DIR="/usr/local/bin"
  else
    INSTALL_DIR="${HOME}/.local/bin"
  fi
fi

mkdir -p "$INSTALL_DIR"
install -m 0755 "${TMP_DIR}/${BIN_NAME}" "${INSTALL_DIR}/${BIN_NAME}"

echo "Installed: $("${INSTALL_DIR}/${BIN_NAME}" --version)"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Note: add ${INSTALL_DIR} to your PATH to run '${BIN_NAME}' from anywhere."
    ;;
esac
