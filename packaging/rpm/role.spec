# Stage the same files as the matching DEB. The desktop binary is optional
# at runtime, so automatic ELF requirements must exclude its GUI libraries.
Name: pathchord-%{role}d
Version: %{release_version}
Release: 1
Summary: PathChord %{role} and local management client
License: LicenseRef-GPL-NC-1.0
Requires: systemd, coreutils
Conflicts: pathchord
%if "%{role}" == "ingress"
Conflicts: pathchord-egressd, path-chord
Provides: pathchord-desktop
Requires: ca-certificates, iproute, nftables
Suggests: gtk3, webkit2gtk4.1, libappindicator-gtk3, bpftool
%global __requires_exclude_from ^/usr/lib/pathchord/pathchord-desktop$
%else
Conflicts: pathchord-ingressd
%endif

%description
PathChord %{role} runtime with systemd service and pathchordctl.

%install
mkdir -p "%{buildroot}"
cp -a "%{payload}/." "%{buildroot}/"
install -Dm644 "%{account}" "%{buildroot}/usr/lib/sysusers.d/pathchord.conf"

%post
systemd-sysusers /usr/lib/sysusers.d/pathchord.conf
/usr/libexec/pathchord-setup-layout %{role}
if [ -d /run/systemd/system ]; then systemctl daemon-reload; fi

%preun
if [ "$1" = 0 ] && [ -d /run/systemd/system ]; then systemctl stop %{name}.service; fi

%postun
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    if [ "$1" -ge 1 ]; then systemctl try-restart %{name}.service; fi
fi

%files
%dir /etc/pathchord
%dir %attr(0750,root,root) /etc/pathchord/%{role}
%config(noreplace) /etc/pathchord/%{role}/%{role}.yaml
/usr/bin/*
/usr/libexec/pathchord-setup-layout
/usr/lib/systemd/system/%{name}.service
/usr/lib/sysusers.d/pathchord.conf
/usr/lib/tmpfiles.d/pathchord.conf
/usr/share/doc/%{name}
/usr/share/man/*/pathchord.1*
/usr/share/man/zh_CN/man1/pathchord.1*
%if "%{role}" == "ingress"
/usr/lib/pathchord
/usr/share/pathchord
/usr/lib/systemd/user/pathchord-mcp.service
/usr/share/applications/PathChord.desktop
/usr/share/icons/hicolor/scalable/apps/pathchord.svg
%endif
