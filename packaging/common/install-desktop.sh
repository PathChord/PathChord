#!/bin/sh
# Install only the graphical entry point. The role package owns both executables.
set -eu
root=${1:?staging directory}
gui=${2:?desktop executable}
install -Dm755 "$gui" "$root/usr/lib/pathchord/pathchord-desktop"
ln -s ../../bin/pathchord-ingressd "$root/usr/lib/pathchord/pathchord-desktop-ingressd"
ln -s ../../bin/pathchordctl "$root/usr/lib/pathchord/pathchord-desktop-ctl"
install -Dm644 "${3:?desktop icon}" "$root/usr/share/icons/hicolor/scalable/apps/pathchord.svg"
cat > "$root/usr/bin/pathchord-desktop" <<'LAUNCH'
#!/bin/sh
if [ -z "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
    echo 'PathChord requires a graphical session. Use pathchordctl for local management.' >&2
    exit 1
fi
exec /usr/lib/pathchord/pathchord-desktop "$@"
LAUNCH
chmod 755 "$root/usr/bin/pathchord-desktop"
mkdir -p "$root/usr/share/applications"
cat > "$root/usr/share/applications/PathChord.desktop" <<'ENTRY'
[Desktop Entry]
Type=Application
Name=PathChord
Exec=pathchord-desktop
Icon=pathchord
Terminal=false
Categories=Network;
ENTRY
install -Dm644 "$(dirname "$0")/pathchord-mcp.service" "$root/usr/lib/systemd/user/pathchord-mcp.service"
