"""Offline regression checks for Mac App Store package permissions (90255)."""
from pathlib import Path
import tempfile
import unittest

from verify_push import check_mac_permissions


class MacPermissionsTest(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.app = Path(private.name) / 'Kachd.app'
        self.contents = self.app / 'Contents'
        self.contents.mkdir(parents=True)
        self.app.chmod(0o755)
        self.contents.chmod(0o755)
        self.profile = self.contents / 'embedded.provisionprofile'
        self.profile.touch(mode=0o600)
        self.profile.chmod(0o644)

    def test_public_payload_inside_private_staging_with_links(self):
        (self.contents / 'Current').symlink_to('.')
        (self.contents / 'External').symlink_to(self.app.parent)
        check_mac_permissions(self.app)

    def test_owner_only_profile(self):
        self.profile.chmod(0o600)
        with self.assertRaisesRegex(ValueError, 'embedded.provisionprofile.*0600'):
            check_mac_permissions(self.app)

    def test_app_alias_cannot_skip_checks(self):
        alias = self.app.parent / 'Current.app'
        alias.symlink_to(self.app)
        self.profile.chmod(0o600)
        with self.assertRaisesRegex(ValueError, 'embedded.provisionprofile'):
            check_mac_permissions(alias)

    def test_directory_requires_read_and_traverse(self):
        for mode in [0o700, 0o744, 0o711]:
            with self.subTest(mode=mode):
                self.contents.chmod(mode)
                with self.assertRaisesRegex(ValueError, 'Contents .*umask 022'):
                    check_mac_permissions(self.app)

    def test_executable_requires_execute_for_other_users(self):
        binary = self.contents / 'Kachd'
        binary.touch()
        binary.chmod(0o744)
        with self.assertRaisesRegex(ValueError, 'Kachd.*0744'):
            check_mac_permissions(self.app)
        binary.chmod(0o755)
        check_mac_permissions(self.app)


if __name__ == '__main__':
    unittest.main()
