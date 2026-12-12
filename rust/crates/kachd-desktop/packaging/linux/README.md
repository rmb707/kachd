# Local Ubuntu package

Run on the native target architecture, on the oldest Ubuntu release you intend
to support. Use a clean native Cargo configuration (no cross target). The build
needs Rust and the locked crates already cached, the workspace's native build
prerequisites, Bash, Python 3, dpkg-dev, binutils and desktop-file-utils. Keep
the repository's fonts, logo and license files alongside the Rust workspace.
Install Clang 21 or later, libclang, GLib/GIO development headers, pkg-config and the X11
and graphics development libraries. Set `CC=clang-21 CXX=clang++-21` if needed. Run a connected Cargo build once for the
same target and profile to populate the LiveKit WebRTC SDK cache as well as the
Rust crates: Cargo offline mode alone does not prevent SDK build-script downloads.

From the repository root:

```sh
packager=rust/crates/kachd-desktop/packaging/linux/build-deb.sh
timeout 15m "$packager" dev
# For a release build instead:
"$packager" release
```

Both builds are offline, locked and limited to two jobs under `rust/target`.
Dev overrides dependency optimization to zero and adds `~dev` to the package
version. The output path under `rust/target/deb/` is printed last. Version,
binary, description and license come from the desktop crate, not the workspace
version. The launcher uses the native app ID and the same 96px PNG as the app.

`dpkg-shlibdeps` computes versioned ELF dependencies from the staged executable.
The additional dependencies cover winit's X11 and Wayland paths, keyboard and
cursor support, glutin's GLX/EGL and OpenGL/GLES loaders, external URL opening,
and rfd's file chooser portal with a desktop backend. Mesa DRI is recommended;
the machine still needs a working graphics driver and desktop session. Review
these explicit dependencies when changing features or upgrading the GUI stack.

The script validates the launcher and compares the extracted payload with the
staging tree. To check installation without changing the host, set `deb` to
the printed path and run `apt-get -s --no-download install "$deb"`. For an
intentional installation use `sudo apt install "$deb"` so APT resolves Depends.

For an offline X11 smoke test with local Xauthority and permitted user/network
namespaces, run this in Bash, inspect the window, then close it. Do not remove
the isolation if namespace creation fails.

```sh
(
    set -eu
    scratch=$(mktemp -d)
    trap 'rm -rf "$scratch"' EXIT
    dpkg-deb -x "$deb" "$scratch"
    mkdir -m700 "$scratch/home"
    env -i PATH=/usr/bin:/bin HOME="$scratch/home" DISPLAY="$DISPLAY" \
        XAUTHORITY="${XAUTHORITY:-$HOME/.Xauthority}" \
        KACHD_DEFAULT_SERVER_URL=http://127.0.0.1:8080 \
        unshare -Urn "$scratch/usr/bin/kachd-desktop"
)
```

If the Rust cache is incomplete, `"$packager" fixture` packages the installed
Ubuntu `xmessage` from x11-utils under a distinct `kachd-desktop-fixture` name.
Use `"$scratch/usr/bin/kachd-desktop-fixture" -title KachdFixture Packaging-fixture-only`
in place of the executable in the smoke test. This checks packaging and X11
only, not Kachd's ELF requirements, rendering, Wayland or portal functionality.
