#!/bin/sh
# TimedGate CLI (tg) Official POSIX Installer (SHA-256 Cryptographically Verified)
# Usage:
#   curl -fsSL https://timedgate.com/install.sh | sh
#   TG_INSTALL_DIR="$HOME/bin" curl -fsSL https://timedgate.com/install.sh | sh
set -eu

BASE_URL="${TG_DOWNLOAD_BASE:-https://timedgate.com/downloads}"

OS_RAW="$(uname -s 2>/dev/null || echo unknown)"
case "$OS_RAW" in
  Darwin) OS="darwin" ;;
  Linux)  OS="linux" ;;
  MINGW*|MSYS*|CYGWIN*)
    echo "error: Windows detected. Install tg.exe via PowerShell instead:" >&2
    echo "  Invoke-WebRequest -Uri ${BASE_URL}/tg-windows-amd64.exe -OutFile tg.exe" >&2
    exit 1
    ;;
  *)
    echo "error: unsupported operating system '${OS_RAW}' (supported: Darwin, Linux, Windows)" >&2
    exit 1
    ;;
esac

ARCH_RAW="$(uname -m 2>/dev/null || echo unknown)"
case "$ARCH_RAW" in
  x86_64|amd64)  ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *)
    echo "error: unsupported CPU architecture '${ARCH_RAW}' (supported: amd64, arm64)" >&2
    exit 1
    ;;
esac

ASSET="tg-${OS}-${ARCH}"
TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t tg-install)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

fetch_file() {
  src="$1"
  dst="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 2 -o "$dst" "$src"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dst" "$src"
  else
    echo "error: curl or wget is required to download ${src}" >&2
    exit 1
  fi
}

echo "==> Downloading ${ASSET} and SHA256SUMS from ${BASE_URL}..."
fetch_file "${BASE_URL}/${ASSET}" "${TMP_DIR}/${ASSET}"
fetch_file "${BASE_URL}/tg-SHA256SUMS.txt" "${TMP_DIR}/tg-SHA256SUMS.txt"

EXPECTED_SHA="$(awk -v target="${ASSET}" '$2 == target || $2 == ("*" target) { print $1; exit }' "${TMP_DIR}/tg-SHA256SUMS.txt")"
if [ -z "$EXPECTED_SHA" ]; then
  echo "error: could not find expected SHA-256 entry for ${ASSET} in tg-SHA256SUMS.txt" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ASSET}" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "${TMP_DIR}/${ASSET}" | awk '{ print $1 }')"
elif command -v openssl >/dev/null 2>&1; then
  ACTUAL_SHA="$(openssl dgst -sha256 "${TMP_DIR}/${ASSET}" | awk '{ print $NF }')"
else
  echo "error: sha256sum, shasum, or openssl is required to verify binary integrity" >&2
  exit 1
fi

if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  echo "error: SHA-256 checksum verification FAILED for ${ASSET}" >&2
  echo "  expected: ${EXPECTED_SHA}" >&2
  echo "  actual:   ${ACTUAL_SHA}" >&2
  exit 1
fi
echo "==> Verified SHA-256: ${ACTUAL_SHA}"

if [ -n "${TG_INSTALL_DIR:-}" ]; then
  DEST_DIR="$TG_INSTALL_DIR"
elif [ -d "/usr/local/bin" ] && [ -w "/usr/local/bin" ]; then
  DEST_DIR="/usr/local/bin"
else
  DEST_DIR="${HOME}/.local/bin"
fi

mkdir -p "$DEST_DIR"
chmod 0755 "${TMP_DIR}/${ASSET}"
mv "${TMP_DIR}/${ASSET}" "${DEST_DIR}/tg"

echo "==> Installed tg to ${DEST_DIR}/tg"
"${DEST_DIR}/tg" --version 2>/dev/null || true

case ":${PATH:-}:" in
  *":${DEST_DIR}:"*) ;;
  *)
    echo ""
    echo "NOTE: Add ${DEST_DIR} to your PATH:"
    echo "  export PATH=\"${DEST_DIR}:\$PATH\""
    ;;
esac

echo ""
echo "Next steps:"
echo "  1. Explore the live console sandbox (no signup): https://app.timedgate.com/sessions/"
echo "  2. Authenticate your CLI against your workspace: tg login"
