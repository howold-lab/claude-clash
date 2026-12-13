#!/bin/bash
set -euo pipefail

WORK=${1:?usage: build.sh <isolated-work-directory>}
HERE=$(cd "$(dirname "$0")" && pwd)
GO=${MIHOMO_GO:-go}
VERSION=v1.19.33-ts-r64-tun-tls
SOURCE_SHA=e7c596b37ff27ec487d19b1920f73e0c97a78067ea35766530ee9659ade72711

[[ $("$GO" version) == 'go version go1.23.4 darwin/arm64' ]] || {
    echo 'Use Go 1.23.4 on darwin/arm64 to retain macOS 11 compatibility.' >&2
    exit 1
}
mkdir -p "$WORK"
WORK=$(cd "$WORK" && pwd)
ARCHIVE="$WORK/mihomo-v1.19.33-source.tar.gz"
if [[ ! -f "$ARCHIVE" ]]; then
    curl --fail --location --proto '=https' --tlsv1.2 \
        https://codeload.github.com/MetaCubeX/mihomo/tar.gz/refs/tags/v1.19.33 \
        --output "$ARCHIVE"
fi
[[ $(shasum -a 256 "$ARCHIVE" | cut -d ' ' -f 1) == "$SOURCE_SHA" ]] || {
    echo 'Mihomo source archive checksum mismatch.' >&2
    exit 1
}
mkdir -p "$WORK/source" "$WORK/bin"
tar -xzmf "$ARCHIVE" -C "$WORK/source"
SOURCE="$WORK/source/mihomo-1.19.33"
clang -O2 "$HERE/layout.c" -o "$WORK/layout"
"$WORK/layout" | "$(dirname "$(command -v "$GO")")/gofmt" > "$WORK/process_darwin_layout.go"
cmp "$WORK/process_darwin_layout.go" "$HERE/process_darwin_layout.go"
cp "$HERE/process_darwin.go" "$HERE/process_darwin_layout.go" "$HERE/process_darwin_test.go" "$SOURCE/component/process/"
patch --batch -d "$SOURCE" -p1 < "$HERE/tun-tls.patch"
cp "$HERE/tun_tls.go" "$HERE/tun_tls_test.go" "$SOURCE/component/sniffer/"
export GOTOOLCHAIN=local MACOSX_DEPLOYMENT_TARGET=11.0
export GOMAXPROCS=${GOMAXPROCS:-2}
BUILD_TIME=${TS_CLASH_CORE_BUILD_TIME:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}
cd "$SOURCE"
CGO_ENABLED=1 "$GO" test -mod=readonly -race -count=1 ./component/process
CGO_ENABLED=0 "$GO" test -mod=readonly -count=1 ./component/sniffer -run TestGuardTunTLS
CGO_ENABLED=0 "$GO" build -mod=readonly -p 2 -tags with_gvisor -trimpath \
    -ldflags "-s -w -buildid= -X github.com/metacubex/mihomo/constant.Version=$VERSION -X github.com/metacubex/mihomo/constant.BuildTime=$BUILD_TIME" \
    -o "$WORK/bin/verge-mihomo" .
"$WORK/bin/verge-mihomo" -v
