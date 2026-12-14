#!/usr/bin/env bash
# Builds OpenSuite-rs-x86_64.AppImage. Run from anywhere; operates on the repo.
# Uses an existing release binary if $OPENSUITE_BIN points at one, else builds.
set -euo pipefail
cd "$(dirname "$0")/../.."
BIN="${OPENSUITE_BIN:-target/release/opensuite}"
if [ ! -x "$BIN" ]; then
  echo "Compilation du binaire release…"
  cargo build --release
  BIN="target/release/opensuite"
fi

APPDIR="OpenSuite-rs.AppDir"
rm -rf "$APPDIR"
install -Dm755 "$BIN"                               "$APPDIR/usr/bin/opensuite"
install -Dm644 packaging/appimage/opensuite.svg     "$APPDIR/usr/share/icons/hicolor/scalable/apps/opensuite.svg"
install -Dm644 packaging/appimage/opensuite.desktop "$APPDIR/usr/share/applications/opensuite.desktop"
cp packaging/appimage/opensuite.svg     "$APPDIR/opensuite.svg"
cp packaging/appimage/opensuite.desktop "$APPDIR/opensuite.desktop"
install -Dm755 packaging/appimage/AppRun            "$APPDIR/AppRun"

TOOL="${APPIMAGETOOL:-$(pwd)/appimagetool-x86_64.AppImage}"
if [ ! -x "$TOOL" ]; then
  echo "Téléchargement d'appimagetool…"
  wget -qO "$TOOL" https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-x86_64.AppImage
  chmod +x "$TOOL"
fi

export ARCH=x86_64
echo "Assemblage de l'AppImage…"
APPIMAGE_EXTRACT_AND_RUN=1 "$TOOL" "$APPDIR" OpenSuite-rs-x86_64.AppImage
echo "OK : OpenSuite-rs-x86_64.AppImage"
