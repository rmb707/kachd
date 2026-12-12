#!/usr/bin/env python3
"""Check an exported Apple app's push configuration and Mac install permissions."""
import argparse
import json
import plistlib
from pathlib import Path
import stat
import subprocess


def check_mac_permissions(app: Path) -> None:
    # The installer can own these files as root. Reading them as the build
    # user (or checking os.access) doesn't prove another user can run the app.
    app = app.resolve(strict=True)
    pending = [app]
    while pending:
        path = pending.pop()
        mode = path.lstat().st_mode
        if stat.S_ISLNK(mode):
            # Framework links have no independent access bits. Check the real
            # files in the bundle, without traversing aliases or external paths.
            continue
        required = stat.S_IROTH
        if stat.S_ISDIR(mode) or mode & stat.S_IXUSR:
            required |= stat.S_IXOTH
        if mode & required != required:
            raise ValueError(f'Mac package not accessible to all users: {path.relative_to(app)} '
                             f'({stat.S_IMODE(mode):04o}). Re-archive and export with umask 022.')
        if stat.S_ISDIR(mode):
            pending.extend(path.iterdir())


def verify(app: Path, topic: str, environment: str) -> dict:
    mac = (app / 'Contents/Info.plist').is_file()
    if mac:
        check_mac_permissions(app)
    info = plistlib.loads((app / ('Contents/Info.plist' if mac else 'Info.plist')).read_bytes())
    subprocess.run(['codesign', '--verify', '--strict', str(app)], check=True)
    signing = plistlib.loads(subprocess.check_output(
        ['codesign', '--display', '--entitlements', '-', '--xml', str(app)], stderr=subprocess.DEVNULL))
    key = 'com.apple.developer.aps-environment' if mac else 'aps-environment'
    identifier = 'com.apple.application-identifier' if mac else 'application-identifier'
    if info.get('CFBundleIdentifier') != topic or signing.get(identifier, '').partition('.')[2] != topic:
        raise ValueError('Signed application identifier does not match the APNs topic')
    if signing.get(key) != environment or info.get('KACHD_APNS_ENVIRONMENT') != environment:
        raise ValueError(f'Expected {environment} in both {key} and KACHD_APNS_ENVIRONMENT')
    if mac and signing.get('com.apple.security.app-sandbox') is not True:
        raise ValueError('Missing macOS App Sandbox entitlement')
    return {'platform': 'macos' if mac else 'ios', 'topic': topic, 'build': info['CFBundleVersion'],
            'signature': 'verified', 'apns': signing[key], 'plist': info['KACHD_APNS_ENVIRONMENT']}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('app', type=Path, help='Path to the signed .app inside the unpacked export')
    parser.add_argument('--topic', required=True, help='App ID bundle identifier configured on the server')
    parser.add_argument('--environment', choices=['development', 'production'], default='production')
    args = parser.parse_args()
    try:
        print(json.dumps(verify(args.app, args.topic, args.environment)))
    except (KeyError, OSError, ValueError, plistlib.InvalidFileException, subprocess.CalledProcessError) as error:
        parser.exit(1, f'Apple push verification failed: {error}\n')
