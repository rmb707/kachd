#!/bin/bash
# Link the actual Debug app implementation, replacing only the SwiftUI entry point.
set -euo pipefail
cd "$(dirname "$0")/.."
dd="$PWD/build/DerivedData"
products="$dd/Build/Products/Debug"
intermediates="$dd/Build/Intermediates.noindex"
list="$intermediates/Kachd.build/Debug/KachdmacOS.build/Objects-normal/arm64/KachdmacOS.LinkFileList"
work="$PWD/../../rust/target/apple-call-check"
mkdir -p "$work"
xcodebuild -project Kachd.xcodeproj -scheme KachdmacOS -configuration Debug \
  -destination 'platform=macOS,arch=arm64' -derivedDataPath "$dd" \
  -disableAutomaticPackageResolution -skipPackageUpdates -jobs 3 \
  ARCHS=arm64 ONLY_ACTIVE_ARCH=YES CODE_SIGN_IDENTITY=- \
  PRODUCT_BUNDLE_IDENTIFIER=com.kachd.desktop.mediaqa build
# Fail instead of silently running a stale or partial executable.
grep -q '/KachdApp.o$' "$list"
grep -v '/KachdApp.o$' "$list" > "$work/objects.list"
xcrun swiftc -parse-as-library -swift-version 5 -target arm64-apple-macos14.0 \
  -I "$products" -I "$products/include" -F "$products" -L "$products" \
  -Xcc "-fmodule-map-file=$intermediates/GeneratedModuleMaps/LKObjCHelpers.modulemap" \
  -Xlinker -filelist -Xlinker "$work/objects.list" -Xlinker -rpath -Xlinker "$products" \
  -lkachd_ffi -framework LiveKitWebRTC -lresolv -lsqlite3 -framework Security \
  -framework SystemConfiguration Tests/CallVideoLoopback.swift -o "$work/KachdMediaCheck"
