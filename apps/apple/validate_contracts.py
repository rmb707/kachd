#!/usr/bin/env python3
"""Validate both native projects. Pass --android to also compile Kotlin and run Android tests and lint."""
import argparse
import hashlib
import json
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile

sys.dont_write_bytecode = True
from generate_contracts import APPLE, ROOT, RUST, bindings, schema, snake

ANDROID = ROOT / "apps/android"
SWIFT = APPLE / "Kachd"
KOTLIN = ANDROID / "app/src/main/java/com/kachd/app"
BRAND = ROOT / "assets/brand"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def openstep(path):
    # PBX project files are OpenStep property lists. Resolve groups and build phases
    # instead of checking just the basenames (which can exist in the wrong group).
    tokens = iter(re.findall(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|[{}()=;,]|[^\s{}()=;,"]+',
                             path.read_text(), re.S))
    tokens = iter(t for t in tokens if not t.startswith(("/*", "//")))
    def parse(t):
        if t == "{":
            result = {}
            for key in tokens:
                if key == "}":
                    return result
                require(next(tokens) == "=", f"Invalid PBX assignment {key}")
                require(key not in result, f"Duplicate PBX key {key}")
                result[parse(key)] = parse(next(tokens))
                require(next(tokens) == ";", "Missing PBX semicolon")
        elif t == "(":
            result = []
            for item in tokens:
                if item == ")":
                    return result
                result.append(parse(item))
                sep = next(tokens)
                if sep == ")":
                    return result
                require(sep == ",", "Invalid PBX array")
        else:
            return json.loads(t) if t.startswith('"') else t
        raise ValueError("Truncated PBX file")
    project = parse(next(tokens))
    require(next(tokens, None) is None, "Trailing PBX data")
    return project


def check_project():
    project = openstep(APPLE / "Kachd.xcodeproj/project.pbxproj")
    objs = project["objects"]
    root = objs[project["rootObject"]]
    paths = {}
    def visit(ref, directory):
        obj = objs[ref]
        path = directory / obj.get("path", "")
        if obj["isa"] == "PBXGroup":
            for child in obj["children"]:
                visit(child, path)
        else:
            paths[ref] = path
            if obj["sourceTree"] == "<group>" and path.suffix != ".xcframework":
                require(path.exists(), f"Missing PBX reference {path}")
    visit(root["mainGroup"], APPLE)
    targets = {objs[t]["name"]: objs[t] for t in root["targets"]}
    require(set(targets) == {"KachdiOS", "KachdmacOS"}, "Incorrect Apple targets")
    sources = set(SWIFT.rglob("*.swift"))
    resources = set((SWIFT / "Resources").iterdir())
    for name, t in targets.items():
        phases = {objs[p]["isa"]: objs[p]["files"] for p in t["buildPhases"]}
        def members(phase):
            return {paths[objs[item]["fileRef"]] for item in phases[phase] if "fileRef" in objs[item]}
        require(members("PBXSourcesBuildPhase") == sources, f"{name}: missing or extra Swift sources")
        require(members("PBXResourcesBuildPhase") == resources, f"{name}: resource mismatch")
        require(APPLE / "Frameworks/KachdCore.xcframework" in members("PBXFrameworksBuildPhase"), f"{name}: missing Rust library")
        package_links = {objs[item]["productRef"] for item in phases["PBXFrameworksBuildPhase"] if "productRef" in objs[item]}
        require(package_links == set(t.get("packageProductDependencies", [])), f"{name}: package link mismatch")
        require({objs[item]["productName"] for item in package_links} == {"LiveKit"}, f"{name}: missing LiveKit")
        require(all(objs[item]["package"] in root["packageReferences"] for item in package_links), f"{name}: missing package reference")
        scheme = ET.parse(APPLE / f"Kachd.xcodeproj/xcshareddata/xcschemes/{name}.xcscheme")
        for ref in scheme.findall(".//BuildableReference"):
            require(objs[ref.get("BlueprintIdentifier")]["name"] == name, f"Broken {name} scheme")
        for c in objs[t["buildConfigurationList"]]["buildConfigurations"]:
            settings = objs[c]["buildSettings"]
            info = plistlib.loads((APPLE / settings["INFOPLIST_FILE"]).read_bytes())
            require(settings.get("ASSETCATALOG_COMPILER_GLOBAL_ACCENT_COLOR_NAME") == "AccentColor",
                    f"{name}: incorrect global accent")
            require(info.get("UIUserInterfaceStyle") == "Dark", f"{name}: incorrect launch appearance")
            require(info.get("UILaunchScreen", {}).get("UIColorName") == "LaunchBackground", f"{name}: missing launch color")
            require(info.get("KACHD_APNS_ENVIRONMENT") == "$(KACHD_APNS_ENVIRONMENT)", f"{name}: missing APNs environment")
            require(settings.get("CODE_SIGN_ENTITLEMENTS") == "$(KACHD_PUSH_FILE_$(KACHD_APNS_ENVIRONMENT))",
                    f"{name}: push entitlements must be selected on the app target")
            for environment in ("development", "production"):
                path = settings.get(f"KACHD_PUSH_FILE_{environment}")
                require(path == f"{name}Push.entitlements", f"{name}: missing {environment} push entitlements")
                key = "aps-environment" if name == "KachdiOS" else "com.apple.developer.aps-environment"
                require(plistlib.loads((APPLE / path).read_bytes()).get(key) == "$(KACHD_APNS_ENVIRONMENT)",
                        f"{name}: APNs signature and Info.plist must use the same setting")
            require(info["CFBundleIdentifier"] == "$(PRODUCT_BUNDLE_IDENTIFIER)", "Incorrect bundle ID substitution")
            require(settings["PRODUCT_BUNDLE_IDENTIFIER"] == ("com.kachd.app" if name == "KachdiOS" else "com.kachd.desktop"), "Incorrect bundle ID")
    for file in (SWIFT / "Resources/Assets.xcassets").rglob("Contents.json"):
        for img in json.loads(file.read_text()).get("images", []):
            if "filename" in img:
                require((file.parent / img["filename"]).is_file(), f"Missing image in {file}")
    assets = SWIFT / "Resources/Assets.xcassets"
    for name, expected in [("AccentColor", "5E6AD2"), ("LaunchBackground", "0C0D10")]:
        colors = json.loads((assets / f"{name}.colorset/Contents.json").read_text())["colors"]
        require(any(color["idiom"] == "universal" and "appearances" not in color for color in colors),
                f"{name}: missing universal color")
        for entry in colors:
            color = entry["color"]
            parts = color["components"]
            actual = "".join(f"{round(float(parts[key]) * 255):02X}" for key in ("red", "green", "blue"))
            require(color["color-space"] == "srgb" and actual == expected and float(parts["alpha"]) == 1,
                    f"{name}: expected opaque sRGB #{expected}")
    print(f"Xcode: 2 targets and schemes; {len(sources)} sources and {len(resources)} resources in each target")


def check_assets():
    pairs = [(BRAND / "kachd-logo.png", SWIFT / "Resources/Assets.xcassets/Logo.imageset/kachd-logo.png"),
             (BRAND / "kachd-logo.png", ANDROID / "app/src/main/res/drawable-nodpi/kachd_logo.png")]
    for font, name in [("Inter", "inter"), ("SpaceGrotesk", "space_grotesk")]:
        for dest in [SWIFT / f"Resources/{font}.ttf", ANDROID / f"app/src/main/res/font/{name}.ttf"]:
            pairs.append((BRAND / f"{font}.ttf", dest))
    for src, dest in pairs:
        require(hashlib.sha256(src.read_bytes()).digest() == hashlib.sha256(dest.read_bytes()).digest(), f"Asset mismatch {dest}")
    icons = list((ANDROID / "app/src/main/res").glob("mipmap-*/ic_launcher.png")) +             list((SWIFT / "Resources/Assets.xcassets/AppIcon.appiconset").glob("*.png")) +             list((SWIFT / "Resources/Assets.xcassets/MacIcon.appiconset").glob("*.png"))
    require(len(icons) >= 20 and all(f.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n" for f in icons), "Missing or invalid app icons")
    print(f"Brand: {len(pairs)} logo/font copies match assets/brand and {len(icons)} app icons verified")


def check_design():
    for ext, root in [("swift", SWIFT / "UI"), ("kt", KOTLIN / "ui")]:
        theme = (root / f"Theme.{ext}").read_text()
        for color in ["08090B", "0C0D10", "111216", "16181D", "1E2028", "5E6AD2", "F7F8F8", "3DD68C", "7C88EC", "EF6461"]:
            require(("#" if ext == "swift" else "0xFF") + color in theme, f"Missing Obsidian Craft v2 {color} in {ext}")
        for legacy in ["131313", "434653", "B1C5FF", "5DD9D8"]:
            require(("#" if ext == "swift" else "0xFF") + legacy not in theme, f"Legacy v1 color {legacy} still present in {ext}")
        require(("monospacedDigit" if ext == "swift" else "tnum") in theme, "Missing tabular figures")
        for file in root.glob("*." + ext):
            src = file.read_text()
            chrome = src
            if file.name == "ChannelThreadScreen.kt":
                # These declarations contain the reaction picker's payloads.
                chrome = re.sub(r"(?m)^val QuickReactions = listOf\([^\n]*\)$", "", chrome)
                chrome = re.sub(r"(?ms)^private val EmojiGroups = listOf\(\n.*?^\)$", "", chrome)
            require(not re.search(r"[\U0001f000-\U0001faff\u2600-\u27bf\ufe0f]", chrome), f"Literal chrome emoji in {file}")
            for line in src.splitlines():
                if "Private conversation" in line or "Private · OpenMLS" in line or "OpenMLS E2EE" in line:
                    if file.stem in {"SignInView", "SignInScreen"} and \
                            '"OpenMLS E2EE private DMs · Self-hostable Rust servers."' in line:
                        continue
                    if file.stem != "Theme":
                        require("isPrivate" in line and file.stem.startswith(("Messages", "DmThread")), f"Unguarded MLS badge in {file}")
    print("UI: Obsidian Craft v2.0 palette, numeric typography, MLS labels and chrome emoji checks passed")



def check_apple_copy():
    sources = {file.stem: file.read_text() for file in (SWIFT / "UI").glob("*.swift")}
    locked_by_screen = {
        "HomeView": ("Security & server", "Recent activity", "Your communities", "Online friends"),
        "NotificationsView": ("Alerts", "All", "Mentions", "Unread", "Turn On Notifications", "Turn On", "Not Now", "You're caught up"),
        "MainShellView": ("Alerts", "Leave Voice", "Accept", "Decline", "End Call"),
        "MessagesView": ("New DM", "Direct Message", "Group DM", "Start Conversation", "Friends", "Requests", "Blocked", "Send Request"),
        "CommunitiesView": ("Create Community", "Join by Invite", "Join Community", "Explore Communities", "Invite People",
                            "Create Channel", "Remove from Community", "Members", "Bans", "Roles", "Audit Log", "Moderation Tools"),
        "ChannelThreadView": ("Create Poll", "Start Thread", "No messages yet", "Copy Text", "Pin Message", "Unpin Message",
                              "Edit Message", "Delete Message", "Clear Vote"),
        "DmThreadView": ("No messages yet", "Add Members", "Make Owner", "Remove Member", "Copy Text", "Edit Message", "Delete Message"),
        "VaultView": ("Upload to Vault", "Files", "My Files", "Purchases", "Sales", "Delete Vault File"),
        "SignInView": ("Sign In", "Create Account", "Username or email", "Connect", "OpenMLS E2EE private DMs · Self-hostable Rust servers."),
        "SettingsView": ("Account", "Privacy & security", "Active sessions", "Notifications", "Server", "Sign out",
                         "Revoke", "Revoke Session", "Set Up This Device", "Set up private messaging", "Ready", "Not set up", "Unavailable"),
        "Theme": ("Try Again", "99+", "now", "Yesterday"),
    }
    for screen, labels in locked_by_screen.items():
        for label in labels:
            require(f'"{label}"' in sources[screen], f"{screen}: missing locked label {label!r}")
    for screen, source in sources.items():
        for label in ["Create", "Discover communities", "Join Invite", "New message", "Not now", "Skip", "Retry",
                      "Saves", "Add people", "Kick", "Save preferences"]:
            require(f'"{label}"' not in source, f"{screen}: retired label {label!r}")
        require("hint:" not in source, f"{screen}: reintroduced Empty hint")
        require(not re.search(r"cornerRadius: [^,)]+\)", source), f"{screen}: unspecified rounded rectangle style")
    for screen, labels in {
        "ChannelThreadView": ("Reply", "Copy Text", "Start Thread", "Unpin Message", "Pin Message", "Edit Message", "Delete Message"),
        "DmThreadView": ("Reply", "Copy Text", "Edit Message", "Delete Message"),
    }.items():
        menu = sources[screen].split(".contextMenu {", 1)[1]
        indices = [menu.index(f'"{label}"') for label in labels]
        require(indices == sorted(indices), f"{screen}: message context menu order")
    sign_in = sources["SignInView"]
    require('Image(systemName: "lock.fill").foregroundStyle(KachdTheme.statusEncrypted)' in sign_in,
            "SignInView: incorrect private messaging footnote icon")
    require("mls_verify_enrollment_code" not in sources["SettingsView"] and
            "mls_confirm_enrollment" not in sources["SettingsView"], "SettingsView: unsupported enrollment calls")
    print("Apple UI: locked labels, continuous corners and enrollment contract checks passed")



def check_android_manifest(manifest, *, release=False):
    """Check source declarations and the resolved base manifest dumped by bundletool."""
    ns = "{http://schemas.android.com/apk/res/android}"
    tools_node = "{http://schemas.android.com/tools}node"
    package = "com.kachd.app"
    app = manifest.find("application")
    require(app is not None and app.get(ns + "enabled", "true") == "true", "Missing or disabled Android application")
    if release:
        require(manifest.get("package") == package, "Wrong release application ID")
        require(app.get(ns + "debuggable", "false") == "false" and app.get(ns + "allowBackup") == "false",
                "Release must disable debugging and backup")
        sdk = manifest.find("uses-sdk")
        require(sdk is not None and int(sdk.get(ns + "targetSdkVersion", "0")) >= 36, "Release targets an old SDK")
    permissions = {p.get(ns + "name") for p in manifest.findall("uses-permission")
                   if p.get(tools_node) != "remove" and p.get(ns + "maxSdkVersion") is None}
    require({
        "android.permission.INTERNET",
        "android.permission.POST_NOTIFICATIONS",
        "android.permission.RECORD_AUDIO",
        "android.permission.CAMERA",
        "android.permission.FOREGROUND_SERVICE",
        "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION",
    } <= permissions, "Missing notification or media permission")
    features = {f.get(ns + "name"): f.get(ns + "required") for f in manifest.findall("uses-feature")
                if f.get(tools_node) != "remove"}
    require(all(features.get("android.hardware." + name) == "false" for name in ("camera", "camera.autofocus", "microphone")),
            "Camera and microphone hardware must remain optional")
    scheme = package + ".auth" if release else "${applicationId}.auth"
    require(any(e.get(ns + "scheme") == scheme and e.get(ns + "host") == "callback"
                for e in app.findall("activity/intent-filter/data")), "Callback must be scoped to the installed application ID")
    flags = {m.get(ns + "name"): m.get(ns + "value") for m in manifest.findall("application/meta-data")}
    require(flags.get("firebase_messaging_installation_id_enabled") == "true",
            "FirebaseMessaging.register() is disabled without Installation ID mode")
    require(flags.get("firebase_messaging_auto_init_enabled") == "false" and
            flags.get("firebase_analytics_collection_enabled") == "false", "Firebase must not auto-start")
    init = [p for p in app.findall("provider") if p.get(ns + "name") == "com.google.firebase.provider.FirebaseInitProvider"]
    require(not init if release else len(init) == 1 and init[0].get(tools_node) == "remove",
            "FirebaseInitProvider must not bypass consent")

    def private_service(name):
        services = [s for s in app.findall("service") if s.get(ns + "name") == name]
        require(len(services) == 1 and services[0].get(tools_node) != "remove" and
                services[0].get(ns + "enabled", "true") == "true" and services[0].get(ns + "exported") == "false",
                f"Expected one enabled private service: {name}")
        return services[0]

    push = private_service(package + ".PushService" if release else ".PushService")
    require(any(a.get(ns + "name") == "com.google.firebase.MESSAGING_EVENT"
                for a in push.findall("intent-filter/action")), "Missing Firebase messaging intent")
    screen = private_service("io.livekit.android.room.track.screencapture.ScreenCaptureService")
    kind = screen.get(ns + "foregroundServiceType", "")
    # bundletool can print the resolved Android mediaProjection flag as an integer.
    if release and re.fullmatch(r"0x[0-9a-fA-F]+|[0-9]+", kind):
        kind = int(kind, 16 if kind.startswith("0x") else 10)
    require(screen.get(ns + "stopWithTask") == "true" and kind in ("mediaProjection", 0x20),
            "Expected only mediaProjection with stopWithTask")


def check_android():
    require('applicationId = "com.kachd.app"' in (ANDROID / "app/build.gradle.kts").read_text(), "Wrong application ID")
    check_android_manifest(ET.parse(ANDROID / "app/src/main/AndroidManifest.xml").getroot())
    for f in (ANDROID / "app/src/main/res").rglob("*.xml"):
        ET.parse(f)
    for file in KOTLIN.rglob("*.kt"):
        expected = "com.kachd.app" + "".join("." + p for p in file.parent.relative_to(KOTLIN).parts)
        require(f"package {expected}\n" in file.read_text(), f"Package mismatch in {file}")
    for file in ["settings.gradle.kts", "build.gradle.kts", "app/build.gradle.kts", "gradlew", "gradlew.bat"]:
        require((ANDROID / file).is_file(), f"Missing Android file {file}")
    require("gradle-8.11.1-bin.zip" in (ANDROID / "gradle/wrapper/gradle-wrapper.properties").read_text(), "Incorrect wrapper")
    with zipfile.ZipFile(ANDROID / "gradle/wrapper/gradle-wrapper.jar") as jar:
        require("org/gradle/wrapper/GradleWrapperMain.class" in jar.namelist(), "Invalid Gradle wrapper")
    print("Android: FID registration, consent, private push and projection services, optional hardware, resources, source packages and Gradle wrapper validated")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--android", action="store_true", help="Require JDK 17 and Android SDK 36; compile, test and lint")
    parser.add_argument("--android-release-manifest", type=Path, help="Check the final base XML from bundletool dump manifest")
    args = parser.parse_args()
    commands, models = schema()
    rust_names = re.findall(r"^    ([A-Z]\w+)(?:,| \{)$", (RUST / "ffi.rs").read_text().split("pub enum FfiCommand {")[1].split("\n}")[0], re.M)
    require([name for name, _ in commands] == rust_names, "Unparsed Rust variant")
    for file, expected in bindings().items():
        require(file.read_text() == expected, f"Wire bindings drifted: {file}; run generate_contracts.py")
    swift = (SWIFT / "Rust/Protocol.swift").read_text()
    kotlin = (KOTLIN / "rust/Protocol.kt").read_text()
    tags = {snake(op) for op in rust_names}
    require(set(re.findall(r'try wire.encode\("(\w+)", forKey: WireKey\("op"\)\)', swift)) == tags, "Swift op mismatch")
    require(set(re.findall(r'^    @SerialName\("(\w+)"\)$', kotlin, re.M)) == tags, "Kotlin op mismatch")
    print(f"FFI: {len(tags)} operations, {sum(len(p) for _, p in commands)} command fields, {len(models)} typed DTOs agree with Rust")
    check_project()
    check_assets()
    check_design()
    check_apple_copy()
    check_android()
    if args.android_release_manifest:
        check_android_manifest(ET.parse(args.android_release_manifest).getroot(), release=True)
        print("Android release manifest: identity, SDK, backup, callback, consent and media services passed")
    for script in [APPLE / "build-rust-apple.sh", ANDROID / "build-rust-android.sh"]:
        subprocess.run(["bash", "-n", str(script)], check=True)
    if shutil.which("swiftc"):
        sources = [str(file) for file in sorted(SWIFT.rglob("*.swift"))]
        for target in ("arm64-apple-ios17.0", "arm64-apple-macosx14.0"):
            subprocess.run(["swiftc", "-frontend", "-parse", "-target", target, *sources], check=True)
        print("Swift syntax: iOS and macOS passed")
    if args.android:
        wrapper = "gradlew.bat" if sys.platform == "win32" else "gradlew"
        subprocess.run([str(ANDROID / wrapper), ":app:compileDebugKotlin", ":app:testDebugUnitTest", ":app:lintDebug"], cwd=ANDROID, check=True)
    print("Contracts passed.")


if __name__ == "__main__":
    main()
