#!/usr/bin/env bash
set -euo pipefail
umask 022

cd "$(dirname "${BASH_SOURCE[0]}")/../../../.."
workspace=$PWD
target=$workspace/target
mode=${1:-release}
case "$mode" in
    release|dev|fixture) ;;
    *) echo 'Usage: build-deb.sh [release|dev|fixture]' >&2; exit 2 ;;
esac

metadata=$(cargo metadata --offline --locked --no-deps --format-version 1 | python3 -c '
import json, sys
package, = [entry for entry in json.load(sys.stdin)["packages"] if entry["name"] == "kachd-desktop"]
binary, = [entry for entry in package["targets"] if entry["kind"] == ["bin"]]
for field in (package["name"], package["version"], binary["name"], package["description"], package["license"]):
    print(field)
')
mapfile -t fields <<< "$metadata"
package=${fields[0]}
version=${fields[1]/-/~}
binary=${fields[2]}
description=${fields[3]}
app_id=com.kachd.desktop
name=Kachd
arguments=
arch=$(dpkg --print-architecture)
if [[ $mode == fixture ]]; then
    package+=-fixture
    binary=$package
    app_id+=.fixture
    name='Kachd Packaging Fixture'
    arguments=' -title KachdFixture Packaging-fixture-only'
    description='X11 packaging fixture (xmessage, not Kachd)'
    executable=$(command -v xmessage)
else
    profile=debug
    options=(--config 'profile.dev.package."*".opt-level=0')
    if [[ $mode == release ]]; then
        profile=release
        options=(--release)
    else
        version+=~dev
    fi
    cargo build --locked --offline --jobs 2 --target-dir "$target" -p "$package" --bin "$binary" "${options[@]}"
    executable=$target/$profile/$binary
fi

mkdir -p "$target/deb"
scratch=$(mktemp -d "$target/deb/stage.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
cd "$scratch"
mkdir -p debian root/DEBIAN
install -Dm755 "$executable" "root/usr/bin/$binary"
brand=$workspace/../assets/brand
fonts=$brand
license=$workspace/../LICENSE
if [[ ! -f $brand/kachd-logo.png ]]; then
    brand=$workspace/../apps/flutter-client/assets/brand
    fonts=$workspace/../apps/flutter-client/assets/fonts
    license=$workspace/../LICENSE-APACHE-2.0
fi
install -Dm644 "$brand/kachd-logo.png" "root/usr/share/icons/hicolor/96x96/apps/$app_id.png"
docs=root/usr/share/doc/$package
mkdir -p "$docs"
if [[ $mode == fixture ]]; then
    install -m644 /usr/share/doc/x11-utils/copyright "$docs/copyright"
else
    printf 'License: %s\n\n' "${fields[4]}" > "$docs/copyright"
    cat "$workspace/../NOTICE" "$license" >> "$docs/copyright"
    install -m644 "$fonts"/{Inter,SpaceGrotesk}-OFL.txt "$docs/"
fi

launcher=root/usr/share/applications/$app_id.desktop
mkdir -p "$(dirname "$launcher")"
cat > "$launcher" <<EOF
[Desktop Entry]
Type=Application
Name=$name
Exec=$binary$arguments
Icon=$app_id
StartupWMClass=$app_id
Terminal=false
Categories=Network;InstantMessaging;
EOF
desktop-file-validate "$launcher"

printf 'Source: %s\nSection: net\n\nPackage: %s\nArchitecture: any\n' "$package" "$package" > debian/control
linked=$(dpkg-shlibdeps -O "root/usr/bin/$binary")
linked=${linked#shlibs:Depends=}
[[ -n $linked ]]
x11='libx11-6, libx11-xcb1, libxcb1, libxi6, libxcursor1, libxrandr2, libxrender1, libxfixes3, libxkbcommon-x11-0'
wayland='libwayland-client0, libwayland-cursor0, libwayland-egl1'
graphics='libxkbcommon0, libgl1, libglx0, libegl1, libgles2'
desktop='libpulse0, libasound2t64 | libasound2, libxdamage1, libxcomposite1, libdrm2, libgbm1, libpipewire-0.3-0t64 | libpipewire-0.3-0, xdg-utils, xdg-desktop-portal, xdg-desktop-portal-gtk | xdg-desktop-portal-backend'
depends=$(python3 - "$linked" "$x11" "$wayland" "$graphics" "$desktop" <<'PY'
import sys
dependencies = {}
for group in sys.argv[1:]:
    for item in group.split(', '):
        dependencies.setdefault(item.split()[0], item)
print(', '.join(dependencies.values()))
PY
)
cat > root/DEBIAN/control <<EOF
Package: $package
Version: $version
Architecture: $arch
Section: net
Priority: optional
Maintainer: Kachd Contributors <noreply@localhost.invalid>
Depends: $depends
Recommends: libgl1-mesa-dri
Description: $description
EOF
archive=${package}_${version}_${arch}.deb
dpkg-deb --root-owner-group --threads-max=2 --build root "$archive"
dpkg-deb --info "$archive"
dpkg-deb --extract "$archive" check
diff -r --exclude=DEBIAN root check
test -x "check/usr/bin/$binary"
mv "$archive" "$target/deb/"
echo "$target/deb/$archive"
