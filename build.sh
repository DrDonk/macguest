#!/usr/bin/env bash
# Build macguest for macOS, Linux and Windows (amd64 and arm64) from any of them.
#
#   ./build.sh [path/to/macguest.html]
#
# The page is embedded in the binary. Pass the gh-pages copy of macguest.html
# to embed that one; by default the copy in web/ is used.
#
# Copyright (C) 2026, DrDonk. SPDX-License-Identifier: BSD-3-Clause
set -euo pipefail
cd "$(dirname "$0")"

if [ $# -ge 1 ]; then
  cp "$1" web/macguest.html
fi

VERSION=${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}
mkdir -p dist

go vet ./...
go test -count=1 ./...

for os in darwin linux windows; do
  for arch in amd64 arm64; do
    ext=""
    [ "$os" = windows ] && ext=".exe"
    out="dist/macguest-$os-$arch$ext"
    echo "==> $out"
    # CGO off: a self-contained binary, no C toolchain needed for cross builds
    CGO_ENABLED=0 GOOS=$os GOARCH=$arch \
      go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "$out" .
  done
done

ls -l dist
