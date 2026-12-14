#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
name=kaspersky-vm-metrics
version=$(cat VERSION)
revision=${1:-2}
vendor='Kaspersky Presales Russia Team'
[[ $revision =~ ^[1-9][0-9]*$ && $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
payload="$stage/root/usr/lib/$name"
mkdir -p "$payload" "$stage/root/DEBIAN"
tar -xzf "dist/$name-$version-linux-amd64.tar.gz" --strip-components=1 -C "$payload"
(cd "$payload" && sha256sum --strict --check SHA256SUMS)
install -m755 packaging/transaction "$payload/"
cat > "$stage/root/DEBIAN/control" <<END
Package: $name
Version: $version-$revision
Architecture: amd64
Section: admin
Priority: optional
Maintainer: $vendor <vda23@users.noreply.github.com>
Origin: $vendor
Vendor: $vendor
Homepage: https://github.com/vda23/kaspersky-vm-metrics
Depends: bash, coreutils, systemd, iproute2, libc6 (>= 2.17), libcrypt1
Description: Local monitoring dashboard for Kaspersky Vulnerability Management
END
cat > "$stage/root/DEBIAN/postinst" <<'END'
#!/bin/sh
set -e
if [ "$1" = configure ]; then exec /usr/lib/kaspersky-vm-metrics/transaction configure; fi
END
cat > "$stage/root/DEBIAN/prerm" <<'END'
#!/bin/sh
set -e
if [ "$1" = remove ]; then exec /usr/lib/kaspersky-vm-metrics/transaction remove; fi
END
chmod 755 "$stage/root/DEBIAN/"{postinst,prerm}
find "$stage/root" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
dpkg-deb --root-owner-group -Zxz --build "$stage/root" "dist/${name}_${version}-${revision}_amd64.deb"
rpmbuild -bb --target x86_64 --define "_topdir $stage/rpm" --define "payload $payload" \
    --define "pkg_vendor $vendor" --define "pkg_version $version" --define "pkg_revision $revision" \
    --define "_buildhost reproducible" --define "use_source_date_epoch_as_buildtime 1" \
    --define "clamp_mtime_to_source_date_epoch 1" packaging/kaspersky-vm-metrics.spec
cp "$stage/rpm/RPMS/x86_64/$name-$version-$revision.x86_64.rpm" dist/
