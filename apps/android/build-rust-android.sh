#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
root="$(cd ../.. && pwd)"
case "$(uname -s)" in
    Darwin) host=darwin-x86_64; default_sdk="$HOME/Library/Android/sdk";;
    Linux) host=linux-x86_64; default_sdk="$HOME/Android/Sdk";;
    *) echo "Unsupported NDK host" >&2; exit 1;;
esac
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$default_sdk}}"
if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
    [[ -d "$sdk/ndk" ]] || { echo 'Set ANDROID_NDK_HOME or install the NDK under ANDROID_HOME/ndk.' >&2; exit 1; }
    ANDROID_NDK_HOME="$(python3 -c 'import pathlib,sys; print(max((p for p in pathlib.Path(sys.argv[1]).iterdir() if (p/"toolchains/llvm").is_dir()),key=lambda p:tuple(int(n) for n in p.name.split(".") if n.isdigit())))' "$sdk/ndk")"
fi
bin="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$host/bin"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/rust/target}"
for abi in arm64-v8a x86_64; do
    case "$abi" in arm64-v8a) target=aarch64-linux-android;; *) target=x86_64-linux-android;; esac
    key="${target//-/_}"
    upper="$(echo "$key" | tr '[:lower:]' '[:upper:]')"
    export "CC_$key=$bin/${target}26-clang" "AR_$key=$bin/llvm-ar" "CXX_$key=$bin/${target}26-clang++"
    export "CARGO_TARGET_${upper}_LINKER=$bin/${target}26-clang"
    export "CARGO_TARGET_${upper}_RUSTFLAGS=-C link-arg=-z -C link-arg=max-page-size=16384"
    rustup target add "$target"
    cargo build --locked --release --manifest-path "$root/rust/Cargo.toml" -p kachd-ffi --target "$target"
    lib="$CARGO_TARGET_DIR/$target/release/libkachd_ffi.so"
    exports="$("$bin/llvm-nm" -D --defined-only "$lib")"
    for symbol in nativeCall nativeVersion; do
        grep -q " T Java_com_kachd_app_rust_KachdNative_$symbol$" <<<"$exports" || { echo "Missing JNI export $symbol in $lib" >&2; exit 1; }
    done
done
for pair in arm64-v8a:aarch64-linux-android x86_64:x86_64-linux-android; do
    abi="${pair%%:*}"
    target="${pair#*:}"
    mkdir -p "app/src/main/jniLibs/$abi"
    cp "$CARGO_TARGET_DIR/$target/release/libkachd_ffi.so" "app/src/main/jniLibs/$abi/"
done
