Name:           kaspersky-vm-metrics
Version:        %{pkg_version}
Release:        %{pkg_revision}
Vendor:         %{pkg_vendor}
Packager:       %{pkg_vendor}
Summary:        Monitoring dashboard for Kaspersky Vulnerability Management
License:        LicenseRef-Unspecified
URL:            https://github.com/vda23/kaspersky-vm-metrics
Requires:       systemd, bash, coreutils, iproute, libcrypt.so.1()(64bit)
ExclusiveArch:  x86_64
# The ELF has already passed the release checks. Ship those exact bytes.
%global __os_install_post %{nil}
%global debug_package %{nil}

%description
Local Linux AMD64 monitoring dashboard with HTTPS, systemd integration and CEF forwarding.

%install
mkdir -p %{buildroot}/usr/lib/kaspersky-vm-metrics
cp -a %{payload}/. %{buildroot}/usr/lib/kaspersky-vm-metrics/

%post
/usr/lib/kaspersky-vm-metrics/transaction configure

%preun
if [ "$1" -eq 0 ]; then
    /usr/lib/kaspersky-vm-metrics/transaction remove
fi

%files
%defattr(-,root,root,-)
/usr/lib/kaspersky-vm-metrics
