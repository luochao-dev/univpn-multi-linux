import json
import os
from pathlib import Path
import tempfile
import unittest
import uuid
from unittest.mock import patch

import test_linux
from test_linux import profile
from univpn_multi_linux.config import AppError
from univpn_multi_linux.ssh_config import SSHConfig


class SSHConfigTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.config = SSHConfig(self.root)
        self.profile = dict(profile(), id=str(uuid.uuid4()))

    def write(self, text):
        self.config.directory.mkdir(exist_ok=True, mode=0o700)
        self.config.path.write_text(text)
        self.config.path.chmod(0o600)

    def save(self, username='developer', profile=None):
        p = profile or self.profile
        review = self.config.preview(p, username)
        return self.config.install(p, username, review['revision'])

    def test_preview_has_no_writes_install_uses_target_port_and_private_permissions(self):
        self.profile['probe']['port'] = 2222
        review = self.config.preview(self.profile, 'developer')
        self.assertEqual('developer', review['username'])
        self.assertFalse(self.config.directory.exists())
        self.assertIn('Port 2222', review['snippet'])
        self.assertNotIn('vpn.example.com', review['snippet'])
        result = self.save()
        self.assertTrue(result['changed'])
        self.assertIsNone(result['backup'])
        self.assertEqual(0o700, self.config.directory.stat().st_mode & 0o777)
        self.assertEqual(0o600, self.config.path.stat().st_mode & 0o777)
        effective = self.config._effective(self.config.path, '192.0.2.10')
        self.assertEqual('2222', effective['port'])
        self.assertEqual('developer', effective['user'])
        self.assertEqual('/usr/bin/nc -X 5 -x 127.0.0.1:1081 %h %p', effective['proxycommand'])

    def test_backup_preserves_original_bytes_and_global_settings_for_other_hosts(self):
        original = '# 保留\nUser original-user\nHost other\n    HostName 198.51.100.8\n'
        self.write(original)
        before = self.config._effective(self.config.path, 'other')
        result = self.save()
        self.assertEqual(original.encode(), Path(result['backup']).read_bytes())
        self.assertEqual(0o600, Path(result['backup']).stat().st_mode & 0o777)
        self.assertTrue(self.config.path.read_text().endswith(original))
        after = self.config._effective(self.config.path, 'other')
        for key in ('hostname', 'user', 'port', 'proxycommand'):
            self.assertEqual(before.get(key), after.get(key))

    def test_repeated_save_is_noop_update_replaces_only_own_block(self):
        self.save()
        original = self.config.path.read_bytes()
        result = self.save()
        self.assertFalse(result['changed'])
        self.assertEqual(original, self.config.path.read_bytes())
        self.assertFalse(list(self.config.directory.glob('config.bak-*')))
        result = self.save('other-user')
        self.assertTrue(result['changed'])
        self.assertEqual(original, Path(result['backup']).read_bytes())
        self.assertEqual(1, self.config.path.read_text().count('Host 192.0.2.10\n'))
        self.assertEqual('other-user', self.config._effective(self.config.path, '192.0.2.10')['user'])
        self.assertEqual('other-user', self.config.preview(self.profile)['username'])

    def test_equivalent_manual_entry_is_not_duplicated_or_adopted(self):
        original = ('Host 192.0.2.10 alias\n User developer\n'
                    ' ProxyCommand /usr/bin/nc -X 5 -x 127.0.0.1:1081 %h %p\n')
        self.write(original)
        self.assertFalse(self.save()['changed'])
        self.assertEqual(original, self.config.path.read_text())
        with self.assertRaises(AppError):
            self.save('changed-user')
        self.assertEqual(original, self.config.path.read_text())

    def test_same_host_cannot_be_owned_by_two_vpns_and_other_host_can_be_added(self):
        self.save()
        with self.assertRaises(AppError):
            self.save(profile={**self.profile, 'id': str(uuid.uuid4()), 'proxy_port': 1082})
        second = dict(profile(proxy_port=1082, allowed_cidrs=['198.51.100.0/24'],
                              probe={'host': '198.51.100.10', 'port': 22}), id=str(uuid.uuid4()))
        self.save(profile=second)
        self.assertIn('127.0.0.1:1081', self.config._effective(self.config.path, '192.0.2.10')['proxycommand'])
        self.assertIn('127.0.0.1:1082', self.config._effective(self.config.path, '198.51.100.10')['proxycommand'])

    def test_stale_preview_does_not_overwrite_external_edit(self):
        review = self.config.preview(self.profile, 'developer')
        self.write('# changed outside the app\n')
        with self.assertRaises(AppError) as error:
            self.config.install(self.profile, 'developer', review['revision'])
        self.assertEqual(409, error.exception.status)
        self.assertEqual('# changed outside the app\n', self.config.path.read_text())
        self.assertFalse(list(self.config.directory.glob('config.bak-*')))

    def test_input_injection_symlinks_and_nonregular_files_rejected(self):
        for username in ('', '-option', 'user\nHost *', '$(touch /tmp/invalid)', 'u%h', 'a b', True):
            with self.subTest(username=username), self.assertRaises(AppError):
                self.config.preview(self.profile, username)
        outside = self.root / 'outside'
        outside.write_text('# original\n')
        self.config.directory.mkdir(mode=0o700)
        self.config.path.symlink_to(outside)
        with self.assertRaises(AppError):
            self.save()
        self.config.path.unlink()
        os.mkfifo(self.config.path)
        with self.assertRaises(AppError):
            self.save()
        self.assertEqual('# original\n', outside.read_text())

    def test_invalid_existing_config_or_incomplete_managed_markers_are_preserved(self):
        for original in ('NotAnSSHOption yes\n', '# BEGIN UniVPN Multi SSH 192.0.2.10\n'):
            self.write(original)
            with self.assertRaises(AppError):
                self.save()
            self.assertEqual(original, self.config.path.read_text())

    def test_failed_validation_never_replaces_original(self):
        self.write('# original\n')
        review = self.config.preview(self.profile, 'developer')
        effective = self.config._effective(self.config.path, '192.0.2.10')
        with patch.object(self.config, '_effective', side_effect=[effective, AppError('check failed')]):
            with self.assertRaises(AppError):
                self.config.install(self.profile, 'developer', review['revision'])
        self.assertEqual('# original\n', self.config.path.read_text())
        self.assertEqual(['config'], [p.name for p in self.config.directory.iterdir()])


class SSHHttpTests(unittest.TestCase):
    setUp = test_linux.HttpTests.setUp
    tearDown = test_linux.HttpTests.tearDown
    request = test_linux.HttpTests.request

    def test_authorized_preview_save_and_online_vpn_unchanged(self):
        self.manager.ssh_config = SSHConfig(Path(self.temp.name))
        identity = self.manager.add(profile())['id']
        prefix = f'/api/profiles/{identity}/'
        for action in ('ssh-preview', 'ssh-save'):
            self.assertEqual(401, self.request(prefix + action, 'POST', {}, authorized=False)[0])
            self.assertEqual(403, self.request(prefix + action, 'POST', {},
                                              headers={'Origin': 'https://attacker.example'})[0])
        self.manager.connect(identity, {'username': 'vpn-user', 'password': 'private-password'})
        self.manager.entries[identity]['thread'].join(2)
        instance = self.manager.entries[identity]['instance']
        calls = list(instance.calls)
        status, _, raw = self.request(prefix + 'ssh-preview', 'POST', {'username': 'developer'})
        self.assertEqual(200, status)
        review = json.loads(raw)
        self.assertNotIn('private-password', raw.decode())
        self.assertNotIn('vpn-user', raw.decode())
        self.assertFalse(self.manager.ssh_config.path.exists())
        self.assertEqual(409, self.request(prefix + 'ssh-save', 'POST', {'username': 'developer'})[0])
        body = {'username': 'developer', 'revision': review['revision']}
        self.assertEqual(200, self.request(prefix + 'ssh-save', 'POST', body)[0])
        self.assertEqual(calls, instance.calls)
        self.assertFalse(instance.closed)
        self.assertTrue(self.manager.state()['capabilities']['ssh_config'])
