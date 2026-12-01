#!/usr/bin/env bash
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/uname" <<'STUB'
#!/bin/sh
case "$1" in
    -s) echo Linux ;;
    -m) echo aarch64 ;;
    *) exit 2 ;;
esac
STUB
chmod +x "$tmp/uname"
if PATH="$tmp:$PATH" bash install.sh --preflight > "$tmp/result" 2>&1; then
    echo 'Unexpectedly accepted a non-AMD64 system' >&2
    exit 1
fi
grep -Fq 'только Linux AMD64' "$tmp/result"
if make -n GOARCH=arm64 package > "$tmp/result" 2>&1; then exit 1; fi
grep -Fq 'supports linux/amd64 only' "$tmp/result"
