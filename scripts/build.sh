#!/bin/sh
# Builds the release archives into dist/. They are static, so that the same program
# also runs inside the device containers.
set -eu
cd "$(dirname "$0")/.."
mkdir -p dist
for target in ${*:-linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64}; do
  os=${target%/*} arch=${target#*/} name=mqttweaver
  [ "$os" = windows ] && name=mqttweaver.exe
  out=dist/mqttweaver-$os-$arch
  mkdir -p "$out"
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w" -o "$out/$name" ./cmd/mqttweaver
  cp LICENSE "$out/"
  if [ "$os" = windows ]; then
    if command -v zip > /dev/null; then (cd "$out" && zip -q "../mqttweaver-$os-$arch.zip" "$name" LICENSE)
    else (cd "$out" && 7z a -bso0 "../mqttweaver-$os-$arch.zip" "$name" LICENSE); fi
  else
    tar -czf "$out.tar.gz" -C "$out" "$name" LICENSE
  fi
done
cd dist
if command -v sha256sum > /dev/null; then sha256sum --text *.tar.gz *.zip 2> /dev/null > checksums.txt || true
else shasum -a 256 *.tar.gz *.zip 2> /dev/null > checksums.txt || true; fi
cat checksums.txt
