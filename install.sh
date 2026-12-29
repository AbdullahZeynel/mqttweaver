#!/bin/sh
# Installs the latest release of MQTTWeaver for the current user (Linux, macOS).
#   curl -fsSL https://raw.githubusercontent.com/AbdullahZeynel/mqttweaver/main/install.sh | sh
# MQTTWEAVER_BIN chooses another folder than ~/.local/bin.
set -eu

from=${MQTTWEAVER_DOWNLOAD:-https://github.com/AbdullahZeynel/mqttweaver/releases/latest/download}
bin=${MQTTWEAVER_BIN:-$HOME/.local/bin}

case $(uname -s) in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) echo "✗ no build for $(uname -s)" >&2; exit 1 ;;
esac
case $(uname -m) in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) echo "✗ no build for $(uname -m)" >&2; exit 1 ;;
esac
file=mqttweaver-$os-$arch.tar.gz

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
curl -fsSL -O "$from/$file" -O "$from/checksums.txt"
grep " $file\$" checksums.txt > expected.txt
if command -v sha256sum > /dev/null; then sha256sum -c expected.txt > /dev/null
else shasum -a 256 -c expected.txt > /dev/null; fi
tar -xzf "$file"
mkdir -p "$bin"
mv -f mqttweaver "$bin/mqttweaver"

echo "✓ $("$bin/mqttweaver" --version) installed in $bin"
case ":$PATH:" in
  *":$bin:"*) echo "  Run: mqttweaver" ;;
  *) echo "  Add $bin to your PATH, then run: mqttweaver" ;;
esac
