#!/bin/sh
# Build dist/netra_<version>_all.deb  (needs only dpkg-deb).
set -eu
cd "$(dirname "$0")/.."
VERSION=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' src/netra/__init__.py)
MAINTAINER=${DEB_MAINTAINER:-"Mustafa Kaplan <MustafaKpn@users.noreply.github.com>"}
ROOT=$(mktemp -d)
trap 'rm -rf "$ROOT"' EXIT

PKG="$ROOT/usr/lib/python3/dist-packages/netra"
mkdir -p "$PKG" "$ROOT/usr/bin" "$ROOT/usr/share/applications" \
    "$ROOT/usr/share/icons/hicolor/scalable/apps" \
    "$ROOT/usr/share/doc/netra" "$ROOT/DEBIAN"
cp src/netra/*.py "$PKG/"
cp -r src/netra/web src/netra/data "$PKG/"
find "$PKG" -name __pycache__ -prune -exec rm -rf {} +

cat > "$ROOT/usr/bin/netra" <<'PY'
#!/usr/bin/python3
from netra.app import main
raise SystemExit(main())
PY
chmod 755 "$ROOT/usr/bin/netra"
cp packaging/netra.desktop "$ROOT/usr/share/applications/"
cp src/netra/web/icon.svg \
    "$ROOT/usr/share/icons/hicolor/scalable/apps/netra.svg"
cp README.md THIRD_PARTY_NOTICES.md CHANGELOG.md "$ROOT/usr/share/doc/netra/"
cp LICENSE "$ROOT/usr/share/doc/netra/copyright"
find "$ROOT" -type d -exec chmod 755 {} +
find "$ROOT" -type f ! -path "$ROOT/usr/bin/*" -exec chmod 644 {} +

SIZE=$(du -sk "$ROOT/usr" | cut -f1)
cat > "$ROOT/DEBIAN/control" <<CTL
Package: netra
Version: $VERSION
Section: net
Priority: optional
Architecture: all
Depends: python3 (>= 3.10), python3-psutil
Recommends: python3-gi, gir1.2-gtk-3.0, gir1.2-webkit2-4.1, wireshark-common, pkexec | policykit-1
Installed-Size: $SIZE
Replaces: network-inspector
Conflicts: network-inspector
Maintainer: $MAINTAINER
Homepage: https://github.com/MustafaKpn/netra
Description: Friendly live network traffic inspector
 Shows network interfaces, live traffic with country flags, a saved book of
 every address contacted (with when it was called), and statistics charts.
 Runs entirely on this computer; lookups are offline.
CTL
cat > "$ROOT/DEBIAN/postinst" <<'SH'
#!/bin/sh
set -e
if command -v py3compile >/dev/null 2>&1; then
    py3compile -p netra >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi
SH
cat > "$ROOT/DEBIAN/prerm" <<'SH'
#!/bin/sh
set -e
find /usr/lib/python3/dist-packages/netra -name __pycache__ -type d \
    -exec rm -rf {} + 2>/dev/null || true
SH
chmod 755 "$ROOT/DEBIAN/postinst" "$ROOT/DEBIAN/prerm"

mkdir -p dist
OUT="dist/netra_${VERSION}_all.deb"
dpkg-deb --root-owner-group --build "$ROOT" "$OUT" >/dev/null
echo "$OUT"
