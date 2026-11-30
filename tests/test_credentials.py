import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import test_linux
from test_linux import FakeInstance, profile
from univpn_multi_linux.config import AppError
from univpn_multi_linux.manager import Manager


class SavedCredentialsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.manager = Manager(self.root, self.root, factory=FakeInstance)
        self.a = self.manager.add(profile())['id']
        self.b = self.manager.add(profile(proxy_port=1082))['id']

    def tearDown(self):
        self.manager.close()
        self.temp.cleanup()

    def connect(self, identity, body):
        self.manager.connect(identity, body)
        self.manager.entries[identity]['thread'].join(2)
        self.assertFalse(self.manager.entries[identity]['busy'])
        return self.manager.entries[identity]['instance']

    def reload(self):
        self.manager.close()
        self.manager = Manager(self.root, self.root, factory=FakeInstance)

    def test_default_save_survives_disconnect_and_manager_restart(self):
        self.connect(self.a, {'username': 'saved-account', 'password': 'saved-private-password'})
        self.manager.disconnect(self.a)
        self.assertEqual(0o700, self.root.stat().st_mode & 0o777)
        self.assertEqual(0o600, self.manager.credentials.path.stat().st_mode & 0o777)
        self.reload()
        state = self.manager.state()['profiles'][0]
        self.assertTrue(state['has_saved_credentials'])
        self.assertEqual('saved-account', state['saved_username'])
        self.assertNotIn('saved-private-password', json.dumps(self.manager.state()))
        self.assertNotIn('saved-private-password', self.manager.path.read_text())
        instance = self.connect(self.a, {})
        self.assertEqual([('login', {'username': 'saved-account', 'password': 'saved-private-password'})], instance.calls)

    def test_opt_out_uses_saved_password_once_then_removes_and_remembers_preference(self):
        self.connect(self.a, {'username': 'u', 'password': 'saved-private-password'})
        self.manager.disconnect(self.a)
        instance = self.connect(self.a, {'username': 'u', 'password': '', 'remember_credentials': False})
        self.assertEqual('saved-private-password', instance.calls[0][1]['password'])
        self.assertNotIn('saved-private-password', self.manager.credentials.path.read_text())
        self.reload()
        state = self.manager.state()['profiles'][0]
        self.assertFalse(state['has_saved_credentials'])
        self.assertFalse(state['remember_credentials'])
        with self.assertRaises(AppError):
            self.manager.connect(self.a, {})
        self.connect(self.a, {'username': 'u', 'password': 'one-time-password'})
        self.assertNotIn('one-time-password', self.manager.credentials.path.read_text())

    def test_changing_account_requires_password_and_supplied_password_replaces_saved(self):
        self.connect(self.a, {'username': 'alice', 'password': 'old-password'})
        self.manager.disconnect(self.a)
        with self.assertRaises(AppError):
            self.manager.connect(self.a, {'username': 'bob', 'password': ''})
        self.assertFalse(self.manager.entries)
        self.connect(self.a, {'username': 'bob', 'password': 'new-password'})
        self.manager.disconnect(self.a)
        instance = self.connect(self.a, {})
        self.assertEqual({'username': 'bob', 'password': 'new-password'}, instance.calls[0][1])
        self.assertNotIn('old-password', self.manager.credentials.path.read_text())

    def test_no_cross_profile_or_changed_endpoint_credential_reuse(self):
        self.connect(self.a, {'username': 'alice', 'password': 'private-password'})
        self.manager.disconnect(self.a)
        with self.assertRaises(AppError):
            self.manager.connect(self.b, {})
        data = json.loads(self.manager.path.read_text())
        data[0]['gateway'] = 'other.example.com'
        self.manager.path.write_text(json.dumps(data))
        self.reload()
        self.assertFalse(self.manager.state()['profiles'][0]['has_saved_credentials'])
        with self.assertRaises(AppError):
            self.manager.connect(self.a, {})

    def test_forgetting_does_not_disconnect_current_session_and_delete_clears_disk(self):
        instance = self.connect(self.a, {'username': 'u', 'password': 'private-password'})
        self.manager.forget_credentials(self.a)
        self.assertFalse(instance.closed)
        self.assertEqual(1, len(instance.calls))
        self.assertNotIn('private-password', self.manager.credentials.path.read_text())
        self.manager.disconnect(self.a)
        with self.assertRaises(AppError):
            self.manager.connect(self.a, {})
        self.connect(self.b, {'username': 'b', 'password': 'second-private-password'})
        self.manager.disconnect(self.b)
        self.manager.remove(self.b)
        self.assertNotIn(self.b, self.manager.credentials.path.read_text())
        self.assertNotIn('second-private-password', self.manager.credentials.path.read_text())

    def test_sms_is_never_saved_and_existing_session_cannot_overwrite_credentials(self):
        self.connect(self.a, {'username': 'u', 'password': 'private-password'})
        before = self.manager.credentials.path.read_bytes()
        with self.assertRaises(AppError):
            self.manager.connect(self.a, {'username': 'other', 'password': 'replacement'})
        self.manager.sms(self.a, {'code': '349876', 'attempt_id': 'attempt', 'challenge_id': 'challenge'})
        self.manager.entries[self.a]['thread'].join(2)
        self.assertEqual(before, self.manager.credentials.path.read_bytes())
        self.assertNotIn('349876', json.dumps(self.manager.state()))

    def test_storage_failure_and_invalid_remember_option_do_not_start_engine(self):
        with patch('univpn_multi_linux.credentials.atomic_json', side_effect=OSError('secret')):
            with self.assertRaises(AppError) as context:
                self.manager.connect(self.a, {'username': 'u', 'password': 'p'})
            self.assertNotIn('secret', str(context.exception))
        for value in ['true', 1, None]:
            with self.assertRaises(AppError):
                self.manager.connect(self.a, {'username': 'u', 'password': 'p', 'remember_credentials': value})
        self.assertFalse(self.manager.entries)

    def test_credential_file_symlinks_and_non_regular_files_are_rejected(self):
        outside = self.root / 'unrelated.json'
        outside.write_text('{}')
        path = self.root / 'credentials.json'
        path.symlink_to(outside)
        with self.assertRaises(AppError):
            Manager(self.root, self.root, factory=FakeInstance)
        path.unlink()
        os.mkfifo(path)
        with self.assertRaises(AppError):
            Manager(self.root, self.root, factory=FakeInstance)


class CredentialHttpTests(unittest.TestCase):
    setUp = test_linux.HttpTests.setUp
    tearDown = test_linux.HttpTests.tearDown
    request = test_linux.HttpTests.request

    def test_saved_credentials_connect_api_and_authenticated_forget(self):
        identity = self.manager.add(profile())['id']
        prefix = f'/api/profiles/{identity}/'
        body = {'username': 'saved-account', 'password': 'private-password'}
        self.assertEqual(202, self.request(prefix + 'connect', 'POST', body)[0])
        self.manager.entries[identity]['thread'].join(2)
        code, _, raw = self.request('/api/state')
        self.assertEqual(200, code)
        self.assertNotIn(b'private-password', raw)
        self.assertTrue(json.loads(raw)['profiles'][0]['has_saved_credentials'])
        self.assertEqual(200, self.request(prefix + 'disconnect', 'POST', {})[0])
        self.assertEqual(202, self.request(prefix + 'connect', 'POST', {})[0])
        self.manager.entries[identity]['thread'].join(2)
        self.assertEqual(401, self.request(prefix + 'credentials-forget', 'POST', {}, authorized=False)[0])
        self.assertEqual(403, self.request(prefix + 'credentials-forget', 'POST', {},
                                          headers={'Origin': 'https://attacker.example'})[0])
        self.assertEqual(200, self.request(prefix + 'credentials-forget', 'POST', {})[0])
        self.assertFalse(self.manager.state()['profiles'][0]['has_saved_credentials'])
