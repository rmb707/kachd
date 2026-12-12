"""Regression cases for bundletool's resolved Android manifest."""
import unittest
import xml.etree.ElementTree as ET

from validate_contracts import ANDROID, check_android_manifest

NS = "{http://schemas.android.com/apk/res/android}"


class AndroidManifestTest(unittest.TestCase):
    def setUp(self):
        self.manifest = ET.parse(ANDROID / 'app/src/main/AndroidManifest.xml').getroot()
        self.app = self.manifest.find('application')
        self.manifest.set('package', 'com.kachd.app')
        ET.SubElement(self.manifest, 'uses-sdk', {NS + 'targetSdkVersion': '36'})
        self.init = self.app.find(f"provider[@{NS}name='com.google.firebase.provider.FirebaseInitProvider']")
        self.app.remove(self.init)
        self.push = self.app.find(f"service[@{NS}name='.PushService']")
        self.push.set(NS + 'name', 'com.kachd.app.PushService')
        self.screen = self.app.find(f"service[@{NS}foregroundServiceType='mediaProjection']")
        self.screen.set(NS + 'foregroundServiceType', '0x00000020')
        self.callback = self.app.find(f"activity/intent-filter/data[@{NS}host='callback']")
        self.callback.set(NS + 'scheme', 'com.kachd.app.auth')

    def test_resolved_projection_values(self):
        for kind in ['0x00000020', '32', 'mediaProjection']:
            with self.subTest(kind=kind):
                self.screen.set(NS + 'foregroundServiceType', kind)
                check_android_manifest(self.manifest, release=True)

    def test_unsafe_merge(self):
        cases = [(self.screen, 'foregroundServiceType', '0x00000022'),
                 (self.screen, 'stopWithTask', 'false'), (self.screen, 'exported', 'true'),
                 (self.push, 'enabled', 'false'), (self.push, 'exported', 'true'),
                 (self.app, 'debuggable', 'true'), (self.app, 'allowBackup', 'true'),
                 (self.callback, 'scheme', 'com.kachd.app.localqa.auth'),
                 (self.manifest.find('uses-sdk'), 'targetSdkVersion', '35')]
        check_android_manifest(self.manifest, release=True)
        for element, key, value in cases:
            with self.subTest(component=element.get(NS + 'name'), key=key):
                attrs = element.attrib.copy()
                element.set(NS + key, value)
                try:
                    with self.assertRaises(ValueError):
                        check_android_manifest(self.manifest, release=True)
                finally:
                    element.attrib = attrs

    def test_provider_reintroduced(self):
        self.init.attrib.pop('{http://schemas.android.com/tools}node')
        self.app.append(self.init)
        with self.assertRaisesRegex(ValueError, 'consent'):
            check_android_manifest(self.manifest, release=True)

    def test_qa_package(self):
        self.manifest.set('package', 'com.kachd.app.localqa')
        with self.assertRaisesRegex(ValueError, 'application ID'):
            check_android_manifest(self.manifest, release=True)


if __name__ == '__main__':
    unittest.main()
