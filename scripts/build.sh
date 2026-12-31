#!/usr/bin/env bash
# Builds wideowl-gate release archives for every supported platform, with a SHA-256 checksum file:
#
#   scripts/build.sh v0.1.0 [out-dir]
#
# Archives are wideowl-gate_<version>_<os>_<arch>.tar.gz (zip on Windows), each holding the static
# binary, README.md, LICENSE and THIRD_PARTY_NOTICES.md. Builds are reproducible: -trimpath, no
# cgo, no build ID, fixed archive metadata. The build fails when a module linked into the binary
# (as `go version -m` reports it) has no entry, with its exact version, in THIRD_PARTY_NOTICES.md.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
version="${1:?usage: build.sh <version> [out-dir]}"
out="${2:-$ROOT/dist}"
case "$version" in v[0-9]*.[0-9]*.[0-9]*) ;; *) echo "version must look like v1.2.3" >&2; exit 2 ;; esac
rm -rf "$out" && mkdir -p "$out"
out="$(cd "$out" && pwd)" # archives are written from another directory
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# check_notices fails when a dependency linked into the binary is not listed, with its version,
# in THIRD_PARTY_NOTICES.md (licence notices must ship with every archive).
check_notices() {
  local missing=0 mod ver
  grep -q '^## Go standard library and runtime' "$ROOT/THIRD_PARTY_NOTICES.md" || { echo "THIRD_PARTY_NOTICES.md: no entry for the Go standard library" >&2; missing=1; }
  while read -r mod ver; do
    grep -qF "## $mod $ver" "$ROOT/THIRD_PARTY_NOTICES.md" || { echo "THIRD_PARTY_NOTICES.md: no entry for $mod $ver" >&2; missing=1; }
  done < <(go version -m "$1" | awk '$1 == "dep" {print $2, $3}')
  [ "$missing" -eq 0 ] || exit 1
}

for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
  os="${target%/*}" arch="${target#*/}"
  name="wideowl-gate_${version}_${os}_${arch}"
  dir="$work/$name"
  mkdir -p "$dir"
  bin="wideowl-gate"; [ "$os" = windows ] && bin="wideowl-gate.exe"
  (cd "$ROOT" && CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath \
    -ldflags "-s -w -buildid= -X main.version=$version" -o "$dir/$bin" ./cmd/wideowl-gate)
  check_notices "$dir/$bin"
  cp "$ROOT/README.md" "$ROOT/LICENSE" "$ROOT/THIRD_PARTY_NOTICES.md" "$dir/"
  touch -d '2026-01-01T00:00:00Z' "$dir" "$dir"/*
  if [ "$os" = windows ]; then
    (cd "$work" && zip -qrX "$out/$name.zip" "$name")
  else
    tar -C "$work" --sort=name --owner=0 --group=0 --numeric-owner --mtime='2026-01-01 00:00Z' -cf - "$name" | gzip -n > "$out/$name.tar.gz"
  fi
done
(cd "$out" && sha256sum wideowl-gate_* > checksums.txt)
cat "$out/checksums.txt"
