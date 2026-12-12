#!/usr/bin/env python3
"""Fail a push-enabled release gate if the exported app cannot register for APNs."""
import argparse
import json
import plistlib
from pathlib import Path
import subprocess


def verify(app: Path, topic: str, environment: str) -> dict:
    mac = (app / 'Contents/Info.plist').is_file()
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
