#!/bin/sh
# Install pellicle and pellicle-vaultd.
# Usage:
#   curl -fsSL https://pellicle.auxlo.xyz/install.sh | sh
#   curl -fsSL https://pellicle.auxlo.xyz/install.sh | sh -s -- [VERSION] [--no-modify-path]
# Installs the pellicle and pellicle-vaultd binaries into ~/.local/bin.
# Environment:
#   PELLICLE_VERSION    Install a specific version (e.g. 0.1.0) instead of latest
#   PELLICLE_BASE_URL   Override the download base URL (for mirrors and tests)
set -eu

BASE_URL="${PELLICLE_BASE_URL:-https://pellicle.auxlo.xyz}"
TARGET="${PELLICLE_VERSION:-latest}"
NO_MODIFY_PATH=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --no-modify-path) NO_MODIFY_PATH=1; shift ;;
    -h|--help)
      cat <<'EOF'
pellicle installer

Usage: curl -fsSL https://pellicle.auxlo.xyz/install.sh | sh [-s -- [VERSION] [--no-modify-path]]
  VERSION            Install a specific version (e.g. 0.1.0) instead of latest
  --no-modify-path   Do not add ~/.local/bin to your shell profile

Environment:
  PELLICLE_VERSION   Same as VERSION
  PELLICLE_BASE_URL  Override the download base URL (for mirrors and tests)
EOF
      exit 0 ;;
    -*) printf 'Unknown option: %s\n' "$1" >&2; exit 2 ;;
    *) TARGET="$1"; shift ;;
  esac
done

TARGET="${TARGET#v}"
TARGET="${TARGET#pellicle-v}"

case "$(uname -s)" in
  Linux) os="linux" ;;
  *) printf 'Unsupported operating system: %s. Pellicle release binaries are Linux only; build from source instead: https://github.com/EmperorMK/pellicle\n' "$(uname -s)" >&2; exit 1 ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch="amd64" ;;
  arm64|aarch64) arch="arm64" ;;
  *) printf 'Unsupported architecture: %s\n' "$(uname -m)" >&2; exit 1 ;;
esac
platform="${os}-${arch}"

command -v curl >/dev/null 2>&1 || { printf 'curl is required.\n' >&2; exit 1; }

if [ "$TARGET" = "latest" ]; then
  TARGET="$(curl -fsSL --retry 2 "${BASE_URL}/releases/latest" | tr -d '\r\n[:space:]')"
  case "$TARGET" in
    [0-9]*) ;;
    *) printf 'Failed to resolve the latest pellicle version from %s.\n' "$BASE_URL" >&2; exit 1 ;;
  esac
fi

manifest="$(curl -fsSL --retry 2 "${BASE_URL}/releases/${TARGET}/manifest.json")"
field() {
  printf '%s\n' "$manifest" | tr -d ' \n' | sed -n "s/.*\"${platform}\":{[^}]*\"$1\":\"\\([^\"]*\\)\".*/\\1/p"
}

verify() {
  # verify <file> <expected-sha256>
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$1" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$1" | awk '{print $1}')"
  else
    printf 'sha256sum or shasum is required to verify the download.\n' >&2; exit 1
  fi
  [ "$actual" = "$2" ] || { printf 'Checksum mismatch for %s\n' "$1" >&2; exit 1; }
}

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT INT TERM

bin_dir="${HOME}/.local/bin"
mkdir -p "$bin_dir"

install_one() {
  # install_one <manifest-file-key> <manifest-sha-key> <installed-name>
  file="$(field "$1")"
  sha="$(field "$2")"
  [ -n "$file" ] && [ -n "$sha" ] || { printf 'No pellicle build for %s in %s.\n' "$platform" "$TARGET" >&2; exit 1; }
  printf 'Downloading %s %s (%s)...\n' "$3" "$TARGET" "$platform"
  curl -fsSL --retry 2 -o "${tmp_dir}/${file}" "${BASE_URL}/releases/${TARGET}/${file}"
  verify "${tmp_dir}/${file}" "$sha"
  chmod 755 "${tmp_dir}/${file}"
  mv "${tmp_dir}/${file}" "${bin_dir}/$3"
}

install_one file sha256 pellicle
install_one vaultd_file vaultd_sha256 pellicle-vaultd

case ":${PATH}:" in
  *":${bin_dir}:"*) ;;
  *)
    if [ -z "$NO_MODIFY_PATH" ]; then
      line="export PATH=\"\$HOME/.local/bin:\$PATH\""
      for rc in "$HOME/.profile" "$HOME/.bashrc" "$HOME/.zshrc"; do
        if [ -f "$rc" ] && ! grep -qF '.local/bin' "$rc"; then printf '\n%s\n' "$line" >> "$rc"; fi
      done
      printf 'Added %s to PATH in your shell profile (restart the shell to use it).\n' "$bin_dir"
    fi
    ;;
esac

printf 'Installed pellicle %s to %s\n' "$TARGET" "${bin_dir}/pellicle"
printf 'Installed pellicle-vaultd %s to %s\n' "$TARGET" "${bin_dir}/pellicle-vaultd"
printf 'Run: %s/pellicle --help\n' "$bin_dir"
printf 'Read the threat model before relying on it: https://github.com/EmperorMK/pellicle#threat-model\n'
