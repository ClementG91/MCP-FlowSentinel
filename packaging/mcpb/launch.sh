#!/bin/sh
# Starts the bundled binary matching this Linux or macOS machine.
# Windows runs the .exe directly (see manifest.json).
set -eu
dir=$(cd "$(dirname "$0")" && pwd)
case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) echo "mcp-flowsentinel: unsupported system $(uname -s)" >&2; exit 1 ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) echo "mcp-flowsentinel: unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac
bin="$dir/mcp-flowsentinel-$os-$arch"
# Some installers drop the executable bit while extracting the bundle.
[ -x "$bin" ] || chmod +x "$bin"
exec "$bin" "$@"
