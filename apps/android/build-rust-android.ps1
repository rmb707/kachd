$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$root = (Resolve-Path ../..).Path
$ndk = $env:ANDROID_NDK_HOME
if (!$ndk) {
    $sdk = $env:ANDROID_HOME
    if (!$sdk) { $sdk = $env:ANDROID_SDK_ROOT }
    if (!$sdk) { $sdk = Join-Path $env:LOCALAPPDATA 'Android/Sdk' }
    $ndk = (Get-ChildItem "$sdk/ndk" -Directory | Where-Object { Test-Path "$($_.FullName)/toolchains/llvm" } |
        Sort-Object { [version]($_.Name.Split('-')[0]) } -Descending | Select-Object -First 1).FullName
}
if (!$ndk) { throw 'Install the Android NDK or set ANDROID_NDK_HOME.' }
$bin = Join-Path $ndk 'toolchains/llvm/prebuilt/windows-x86_64/bin'
if (!$env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR = "$root/rust/target" }
$targets = @(@('arm64-v8a','aarch64-linux-android'), @('x86_64','x86_64-linux-android'))
foreach ($pair in $targets) {
    $abi, $target = $pair
    $key = $target.Replace('-','_')
    $cc = "$bin/${target}26-clang.cmd"
    Set-Item "env:CC_$key" $cc
    Set-Item "env:CXX_$key" "$bin/${target}26-clang++.cmd"
    Set-Item "env:AR_$key" "$bin/llvm-ar.exe"
    Set-Item "env:CARGO_TARGET_$($key.ToUpperInvariant())_LINKER" $cc
    Set-Item "env:CARGO_TARGET_$($key.ToUpperInvariant())_RUSTFLAGS" '-C link-arg=-z -C link-arg=max-page-size=16384'
    rustup target add $target
    if ($LASTEXITCODE) { throw "rustup failed for $target" }
    cargo build --locked --release --manifest-path "$root/rust/Cargo.toml" -p kachd-ffi --target $target
    if ($LASTEXITCODE) { throw "Cargo failed for $target" }
    $lib = "$env:CARGO_TARGET_DIR/$target/release/libkachd_ffi.so"
    $symbols = & "$bin/llvm-nm.exe" -D --defined-only $lib
    foreach ($method in 'nativeCall','nativeVersion') {
        if (!($symbols -match " T Java_com_kachd_app_rust_KachdNative_${method}$")) { throw "Missing JNI export $method in $lib" }
    }
}
foreach ($pair in $targets) {
    $abi, $target = $pair
    $lib = "$env:CARGO_TARGET_DIR/$target/release/libkachd_ffi.so"
    $dir = "app/src/main/jniLibs/$abi"
    New-Item -ItemType Directory -Force $dir | Out-Null
    Copy-Item $lib $dir -Force
}
