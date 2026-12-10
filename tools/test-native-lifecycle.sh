#!/usr/bin/env bash
# Destructive integration test for an empty disposable systemd machine.
set -euo pipefail
format=${1:?deb or rpm}
files=$(realpath "${2:?package directory}")
name=kaspersky-vm-metrics
root=/opt/$name
payload=/usr/lib/$name
version=$(cat "$files/VERSION")
[[ ! -e $root && ! -e /etc/systemd/system/$name.service && ! -e $payload ]]
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
pkg() {
    case "$format" in
        deb) apt-get -y "$@" ;;
        rpm) dnf -y "$@" ;;
        *) return 2 ;;
    esac
}
install_revision() {
    local revision=$1
    case "$format" in
        deb) pkg install "$files/${name}_${version}-$revision"_amd64.deb
             [[ $(dpkg-query -W -f='${Version}' "$name") == "$version-$revision" ]] ;;
        rpm) pkg install "$files/$name-$version-$revision.x86_64.rpm"
             [[ $(rpm -q --qf '%{VERSION}-%{RELEASE}' "$name") == "$version-$revision" ]] ;;
    esac
}
healthy() {
    systemctl is-active --quiet "$name"
    systemctl is-enabled --quiet "$name"
    [[ $("$root/$name" --probe --port "$1") == "$version" ]]
    cmp "$root/$name" "$payload/$name"
    (cd "$payload" && sha256sum --strict --check SHA256SUMS)
}
install_revision 1
healthy 8999
# Simulate a site using a non-default port and persisting local data.
bash "$root/install.sh" --port 19443
healthy 19443
echo '{}' > "$root/settings.json"
echo '{"test":true}' > "$root/native-test-report.json"
(cd "$root" && sha256sum cert.pem key.pem settings.json native-test-report.json) > "$work/data"
install_revision 2
healthy 19443
if [[ $format == deb ]]; then
    pkg --reinstall install "$files/${name}_${version}-2_amd64.deb"
else
    pkg reinstall "$files/$name-$version-2.x86_64.rpm"
fi
healthy 19443
(cd "$root" && sha256sum --strict --check "$work/data")
pkg remove "$name"
[[ ! -e $payload/transaction && ! -e $root/$name && ! -e /etc/systemd/system/$name.service ]]
if systemctl is-active --quiet "$name"; then exit 1; fi
(cd "$root" && sha256sum --strict --check "$work/data")
