#!/usr/bin/env bash
# macOS 앱(.app)과 설치 이미지(.dmg)를 만든다.
# 결과: dist/installer/mysecurity-<버전>-macos.dmg
#
# 코드 서명·공증(사내 배포 시 필수, Apple Developer ID 필요):
#   MACOS_SIGN_IDENTITY="Developer ID Application: 회사명 (TEAMID)"
#   NOTARY_PROFILE=<xcrun notarytool store-credentials 로 저장한 프로필 이름>
set -euo pipefail
cd "$(dirname "$0")/.."

PYTHON=${PYTHON:-python3}
VERSION=$("$PYTHON" -c "import mysecurity; print(mysecurity.__version__)")
DMG="dist/installer/mysecurity-$VERSION-macos.dmg"

# Intel·Apple Silicon 공용(universal2)으로 만들려면 python.org의 universal2 파이썬이 필요하다
PY_BIN=$("$PYTHON" -c "import os, sys; print(os.path.realpath(sys.executable))")
ARCH_FLAG=""
if [ "$(lipo -archs "$PY_BIN" 2>/dev/null | tr ' ' '\n' | grep -cE '^(x86_64|arm64)$')" = 2 ]; then
  ARCH_FLAG="--target-arch=universal2"
else
  echo "경고: $PY_BIN 은 universal2가 아니어서 이 Mac의 CPU용으로만 만듭니다." >&2
fi

"$PYTHON" -m venv .venv-build
.venv-build/bin/pip install --quiet --upgrade pip pyinstaller
.venv-build/bin/pyinstaller --noconfirm --clean --windowed --name mysecurity $ARCH_FLAG \
  --osx-bundle-identifier com.mysecurity.app launcher.py

if [ -n "${MACOS_SIGN_IDENTITY:-}" ]; then
  codesign --force --deep --options runtime --timestamp \
    --entitlements packaging/macos/entitlements.plist \
    --sign "$MACOS_SIGN_IDENTITY" dist/mysecurity.app
fi

# 앱과 '응용 프로그램' 바로가기를 담은 설치 이미지
STAGE=$(mktemp -d)
cp -R dist/mysecurity.app "$STAGE/"
ln -s /Applications "$STAGE/Applications"
mkdir -p dist/installer
rm -f "$DMG"
hdiutil create -quiet -volname "mysecurity $VERSION" -srcfolder "$STAGE" -ov -format UDZO "$DMG"
rm -rf "$STAGE"

if [ -n "${MACOS_SIGN_IDENTITY:-}" ]; then
  codesign --force --timestamp --sign "$MACOS_SIGN_IDENTITY" "$DMG"
fi
if [ -n "${NOTARY_PROFILE:-}" ]; then
  xcrun notarytool submit "$DMG" --keychain-profile "$NOTARY_PROFILE" --wait
  xcrun stapler staple "$DMG"
fi

echo "완료: $DMG"
