#!/usr/bin/env bash
# Build an architecture-independent .deb of Powerlock from the sources in this repository.
#
# Usage: packaging/deb/build.sh [output-dir]      (default output dir: dist/)
# Optional environment: MAINTAINER="Name <mail>"
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="${1:-$ROOT/dist}"
MAINTAINER="${MAINTAINER:-Potega IT <contact@potegait.com>}"

RAW_VERSION="$(python3 - "$ROOT" <<'PY'
import re, sys
text = open(sys.argv[1] + "/src/powerlock/__about__.py", encoding="utf-8").read()
print(re.search(r'__version__\s*=\s*"([^"]+)"', text).group(1))
PY
)"
# PEP 440 -> Debian: 3.0.0.dev0 -> 3.0.0~dev0, 3.0.0rc1 -> 3.0.0~rc1
VERSION="$(printf '%s' "$RAW_VERSION" | sed -E 's/\.?(dev|a|b|rc)([0-9]+)/~\1\2/')"

PKG="powerlock"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
ROOTFS="$STAGE/${PKG}_${VERSION}_all"

install -d "$ROOTFS/DEBIAN" \
           "$ROOTFS/usr/bin" \
           "$ROOTFS/usr/lib/python3/dist-packages" \
           "$ROOTFS/usr/share/applications" \
           "$ROOTFS/usr/share/pixmaps" \
           "$ROOTFS/usr/share/doc/$PKG"

# Python package (system site-packages path used for arch-independent Debian modules).
cp -r "$ROOT/src/powerlock" "$ROOTFS/usr/lib/python3/dist-packages/"
find "$ROOTFS/usr/lib/python3/dist-packages" -name '__pycache__' -type d -prune -exec rm -rf {} +

# Launchers.
cat > "$ROOTFS/usr/bin/powerlock" <<'EOF'
#!/usr/bin/python3
import sys

from powerlock.cli import main

sys.exit(main())
EOF
cat > "$ROOTFS/usr/bin/powerlock-gui" <<'EOF'
#!/usr/bin/python3
from powerlock.gui import main

main()
EOF
chmod 755 "$ROOTFS/usr/bin/powerlock" "$ROOTFS/usr/bin/powerlock-gui"

# Desktop entry, icon, licence.
cat > "$ROOTFS/usr/share/applications/powerlock.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Powerlock
Comment=Encrypt and decrypt files and directories
Exec=powerlock-gui
Icon=powerlock
Terminal=false
StartupWMClass=Powerlock
Categories=Utility;Security;
Keywords=encrypt;decrypt;aes;password;
EOF
install -m 644 "$ROOT/powerlock.png" "$ROOTFS/usr/share/pixmaps/powerlock.png"
install -m 644 "$ROOT/LICENSE" "$ROOTFS/usr/share/doc/$PKG/copyright"

INSTALLED_KB="$(du -sk "$ROOTFS" | cut -f1)"
cat > "$ROOTFS/DEBIAN/control" <<EOF
Package: $PKG
Version: $VERSION
Section: utils
Priority: optional
Architecture: all
Depends: python3 (>= 3.9), python3-cryptography (>= 41), python3-argon2, python3-tk
Installed-Size: $INSTALLED_KB
Maintainer: $MAINTAINER
Homepage: https://powerlock.potegait.com/
Description: encrypt and decrypt files and directories
 Powerlock encrypts files and whole directories with AES-256-GCM and a key
 derived from a password with Argon2id. It has a command line tool and a
 simple graphical interface, can hide file names, and can read and migrate
 files made by Powerlock 2.x.
EOF

# Normalise ownership and permissions for a reproducible package.
find "$ROOTFS" -type d -exec chmod 755 {} +
find "$ROOTFS/usr/lib" -type f -exec chmod 644 {} +

mkdir -p "$OUT"
dpkg-deb --root-owner-group -Zxz --build "$ROOTFS" "$OUT/${PKG}_${VERSION}_all.deb" >/dev/null
echo "Built: $OUT/${PKG}_${VERSION}_all.deb"
