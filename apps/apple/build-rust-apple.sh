#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
root="$(cd ../.. && pwd)"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/rust/target}"
export IPHONEOS_DEPLOYMENT_TARGET=17.0 MACOSX_DEPLOYMENT_TARGET=14.0
export CARGO_PROFILE_RELEASE_LTO=false
export RUSTFLAGS="${RUSTFLAGS:-} -C embed-bitcode=no"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
mkdir -p "$scratch/headers" Frameworks
cp "$root/rust/crates/kachd-ffi/include/kachd_ffi.h" include/module.modulemap "$scratch/headers"
args=()
for target in aarch64-apple-ios aarch64-apple-ios-sim aarch64-apple-darwin; do
    rustup target add "$target"
    cargo build --locked --release --manifest-path "$root/rust/Cargo.toml" -p kachd-ffi --target "$target"
    lib="$CARGO_TARGET_DIR/$target/release/libkachd_ffi.a"
    xcrun nm --no-llvm-bc -gU "$lib" > "$scratch/exports"
    for symbol in _kachd_ffi_call _kachd_ffi_free; do
        grep -Eq "[[:space:]]T[[:space:]]+$symbol$" "$scratch/exports" || { echo "Missing $symbol in $lib" >&2; exit 1; }
    done
    args+=(-library "$lib" -headers "$scratch/headers")
done
xcodebuild -create-xcframework "${args[@]}" -output "$scratch/KachdCore.xcframework"
rm -rf Frameworks/KachdCore.xcframework
mv "$scratch/KachdCore.xcframework" Frameworks/
