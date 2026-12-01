#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
arch=$1
case "$arch" in amd64) ;; *) echo "Unsupported architecture: $arch" >&2; exit 1 ;; esac
binary="build/$arch/kaspersky-vm-metrics"
LC_ALL=C readelf -h "$binary" | grep 'Machine:.*Advanced Micro Devices X86-64' >/dev/null || {
    echo 'Expected an x86-64 ELF binary' >&2
    exit 1
}
version=$(cat VERSION)
name="kaspersky-vm-metrics-$version-linux-$arch"
mkdir -p dist
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir "$stage/$name"
install -m755 "build/$arch/kaspersky-vm-metrics" install.sh "$stage/$name/"
install -m644 VERSION KasperskySans-Regular.ttf README.md AGENTS.md SECURITY.md "$stage/$name/"
(cd "$stage/$name" && sha256sum VERSION kaspersky-vm-metrics install.sh KasperskySans-Regular.ttf README.md AGENTS.md SECURITY.md > SHA256SUMS)
epoch=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
tar --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner --mode=u+rwX,go+rX,go-w -C "$stage" -czf "$stage/$name.tar.gz" "$name"
mv "$stage/$name.tar.gz" "dist/$name.tar.gz"
echo "dist/$name.tar.gz"
