#!/bin/bash

# Ustawienia
PACKAGE_NAME="powerlock"
VERSION="2.0.1"
ARCHITECTURE="all"
MAINTAINER="Greg Potega <potegagreg@gmail.com>"
DESCRIPTION="PowerLock - a tool for encrypting and decrypting files and directories with AES-256 encryption."
BUILD_DIR="./build"
DEB_DIR="$BUILD_DIR/$PACKAGE_NAME"

# Czyszczenie poprzednich buildów
rm -rf "$BUILD_DIR"
mkdir -p "$DEB_DIR/DEBIAN"
mkdir -p "$DEB_DIR/usr/bin"
mkdir -p "$DEB_DIR/usr/lib/$PACKAGE_NAME"
mkdir -p "$DEB_DIR/usr/share/applications"
mkdir -p "$DEB_DIR/usr/share/icons"

# Tworzenie pliku kontrolnego
cat <<EOF > "$DEB_DIR/DEBIAN/control"
Package: $PACKAGE_NAME
Version: $VERSION
Section: utils
Priority: optional
Architecture: $ARCHITECTURE
Maintainer: $MAINTAINER
Description: $DESCRIPTION
EOF

# Tworzenie skryptów instalacyjnych (opcjonalne)
cat <<EOF > "$DEB_DIR/DEBIAN/postinst"
#!/bin/bash
chmod +x /usr/bin/powerlock
chmod +x /usr/bin/powerlock-gui
EOF
chmod 755 "$DEB_DIR/DEBIAN/postinst"

cat <<EOF > "$DEB_DIR/DEBIAN/prerm"
#!/bin/bash
echo "Removing PowerLock..."
EOF
chmod 755 "$DEB_DIR/DEBIAN/prerm"

# Kopiowanie plików programu
cp ./powerlock.py "$DEB_DIR/usr/bin/powerlock"
cp ./powerlock_gui.py "$DEB_DIR/usr/bin/powerlock-gui"

# Ustawienie uprawnień wykonywalnych
chmod +x "$DEB_DIR/usr/bin/powerlock"
chmod +x "$DEB_DIR/usr/bin/powerlock-gui"

# Kopiowanie katalogu utils
cp -r ./utils "$DEB_DIR/usr/lib/$PACKAGE_NAME/"

# Dodanie pliku desktopowego dla GUI
cat <<EOF > "$DEB_DIR/usr/share/applications/powerlock-gui.desktop"
[Desktop Entry]
Name=PowerLock GUI
Comment=Encrypt and decrypt files and directories with PowerLock
Exec=/usr/bin/powerlock-gui
Icon=/usr/share/icons/powerlock.png
Terminal=false
Type=Application
Categories=Utility;
EOF

# Dodanie ikony programu (upewnij się, że masz plik powerlock.png)
cp ./powerlock.png "$DEB_DIR/usr/share/icons/powerlock.png"

# Budowanie pakietu .deb
dpkg-deb --build "$DEB_DIR"

# Przeniesienie pakietu .deb do katalogu głównego projektu
mv "$BUILD_DIR/$PACKAGE_NAME.deb" ./

echo "Pakiet .deb został wygenerowany: $PACKAGE_NAME.deb"