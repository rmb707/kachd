fn main() {
    // Standalone macOS executables need usage descriptions too, not just app bundles.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        let root = std::env::var("CARGO_MANIFEST_DIR").unwrap();
        println!("cargo:rerun-if-changed=packaging/macos/Info.plist");
        println!("cargo:rustc-link-arg-bin=kachd-desktop=-Wl,-sectcreate,__TEXT,__info_plist,{root}/packaging/macos/Info.plist");
    }
}
