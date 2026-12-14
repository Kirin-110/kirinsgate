#!/bin/bash
# Builds dist/kirinsgate-windows-amd64.exe and -arm64.exe with the icon and a DPI-aware manifest.
# No cgo on Windows, so this cross-compiles from macOS or Linux.
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="${VERSION:-$(git describe --tags --always 2>/dev/null || echo dev)}"
VERSION="${VERSION#v}"
mkdir -p dist
go run ./tools/mkicons build/icons

# go-winres writes rsrc_windows_*.syso next to main.go; the Go linker picks them up.
WINVER="$(echo "$VERSION" | grep -Eo '^[0-9]+(\.[0-9]+){0,3}' || echo 0.0.0)"
(cd cmd/kirinsgate && go run github.com/tc-hib/go-winres@v0.3.3 simply \
  --icon ../../build/icons/icon-256.png --manifest gui \
  --product-name "Kirins;Gate" --file-description "Kirins;Gate - kill switch for apps" \
  --copyright "© Kirins;Gate - github.com/Kirin-110/kirinsgate" --original-filename kirinsgate.exe \
  --product-version "$WINVER" --file-version "$WINVER" --arch amd64,arm64)

for arch in amd64 arm64; do
  CGO_ENABLED=0 GOOS=windows GOARCH=$arch \
    go build -trimpath -ldflags "-s -w -H windowsgui -X main.version=$VERSION" \
    -o dist/kirinsgate-windows-$arch.exe ./cmd/kirinsgate
done
rm -f cmd/kirinsgate/rsrc_windows_*.syso
echo "built dist/kirinsgate-windows-{amd64,arm64}.exe ($VERSION)"
