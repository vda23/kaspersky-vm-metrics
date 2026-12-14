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
inventory() {
    local vendor='Kaspersky Presales Russia Team'
    case "$format" in
        deb) [[ $(dpkg-query -W -f='${Version}|${Vendor}|${Origin}|${Maintainer}' "$name") == "$version-2|$vendor|$vendor|$vendor <vda23@users.noreply.github.com>" ]] ;;
        rpm) [[ $(rpm -q --qf '%{VERSION}-%{RELEASE}|%{VENDOR}|%{PACKAGER}' "$name") == "$version-2|$vendor|$vendor" ]] ;;
    esac
    echo "Verified $format inventory metadata for $vendor"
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
report="kaspersky-vm-services-state_$(date -d yesterday +%d_%m_%Y).json"
echo '{"test":true}' > "$root/$report"
(cd "$root" && sha256sum cert.pem key.pem settings.json "$report") > "$work/data"
install_revision 2
inventory
healthy 19443
if [[ $format == deb ]]; then
    pkg --reinstall install "$files/${name}_${version}-2_amd64.deb"
else
    pkg reinstall "$files/$name-$version-2.x86_64.rpm"
fi
inventory
healthy 19443
(cd "$root" && sha256sum --strict --check "$work/data")
pkg remove "$name"
[[ ! -e $payload/transaction && ! -e $root/$name && ! -e /etc/systemd/system/$name.service ]]
if systemctl is-active --quiet "$name"; then exit 1; fi
(cd "$root" && sha256sum --strict --check "$work/data")

# Recreate the user's upgrade path on the same host with its preserved state.
previous="$name-1.2.0-linux-amd64"
tar -xzf "$files/$previous.tar.gz" -C "$work"
bash "$work/$previous/install.sh" --port 19443
[[ $("$root/$name" --probe --port 19443) == 1.2.0 ]]
install_revision 2
inventory
healthy 19443
(cd "$root" && sha256sum --strict --check "$work/data")
pkg remove "$name"
