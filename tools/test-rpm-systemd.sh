#!/usr/bin/env bash
set -euo pipefail
files=$(realpath "$1")
work=$(mktemp -d)
container=kvm-rpm-test
trap 'sudo podman rm -f "$container" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
cat > "$work/Containerfile" <<'CONTAINER'
FROM registry.fedoraproject.org/fedora:43
RUN dnf -y install systemd iproute && dnf clean all
CMD ["/sbin/init"]
CONTAINER
sudo podman build -q -t localhost/kvm-rpm-test "$work"
sudo podman run -d --name "$container" --systemd=always --cgroupns=private \
    -v "$files:/packages:ro" -v "$PWD/tools/test-native-lifecycle.sh:/lifecycle.sh:ro" localhost/kvm-rpm-test
sudo podman exec "$container" timeout 60 bash -c 'until systemctl is-active --quiet basic.target; do sleep 1; done'
sudo podman exec "$container" bash /lifecycle.sh rpm /packages
