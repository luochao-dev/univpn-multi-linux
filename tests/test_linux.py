import copy
import http.client
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from univpn_multi_linux.config import AppError, validate, engine_config
from univpn_multi_linux.manager import Manager
from univpn_multi_linux.namespace import bubblewrap_command
from univpn_multi_linux.server import Server


def profile(**extra):
    return {'name': '开发环境', 'gateway': 'vpn.example.com', 'port': 443,
            'proxy_port': 1081, 'allowed_cidrs': ['192.0.2.10/32'],
            'probe': {'host': '192.0.2.10', 'port': 22}, **extra}


class ConfigTests(unittest.TestCase):
    def test_secrets_never_enter_persisted_profile(self):
        result = validate(profile(password='secret', username='user', code='123456'))
        for key in ('password', 'username', 'code'):
            self.assertNotIn(key, result)

    def test_endpoint_field_boundaries_and_injections(self):
        for gateway in ['foo\nbar', '-bad.example', 'a/b', '127.0.0.1', '100.127.254.2',
                        '999.1.2.3', 'a' * 128, '$(touch /tmp/pwn)', '::1']:
            with self.subTest(gateway=gateway), self.assertRaises(AppError):
                validate(profile(gateway=gateway))

    def test_numeric_type_and_port_restrictions(self):
        for value in [True, '443', 0, 65536, 1.5]:
            with self.subTest(value=value), self.assertRaises(AppError):
                validate(profile(port=value))
        with self.assertRaises(AppError):
            validate(profile(proxy_port=80))

    def test_explicit_network_and_probe_required(self):
        for networks in [['0.0.0.0/0'], ['100.127.0.0/16'], ['192.0.2.10/24'], [], ['127.0.0.0/8']]:
            with self.subTest(networks=networks), self.assertRaises(AppError):
                validate(profile(allowed_cidrs=networks))
        with self.assertRaises(AppError):
            validate(profile(probe={'host': '192.0.2.11', 'port': 22}))

    def test_pin_is_explicit_and_complete(self):
        with self.assertRaises(AppError):
            validate(profile(approved_certificate_sha256='abc'))
        result = validate(profile(approved_certificate_sha256='AB' * 32))
        self.assertEqual('ab' * 32, result['approved_certificate_sha256'])
        self.assertEqual('cnem_vnic', engine_config(result)['vpn_interface'])


class FakeInstance:
    def __init__(self, profile, runtime, vendor):
        self.closed = False
        self.profile = profile
        self.calls = []
        self.status = {'state': 'idle', 'engine_alive': True}

    def start(self):
        return self

    def call(self, command, **body):
        if self.closed:
            raise OSError()
        if command != 'status':
            self.calls.append((command, body))
        if command == 'login':
            self.status = {'state': 'awaiting_sms', 'attempt_id': 'attempt', 'challenge_id': 'challenge',
                           'engine_alive': True, 'data_plane_ready': False}
        if command == 'sms':
            self.status = {'state': 'authenticated', 'engine_alive': True, 'data_plane_ready': True}
        return dict(self.status)

    def close(self):
        self.closed = True


class ManagerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.manager = Manager(Path(self.temp.name), Path(self.temp.name), factory=FakeInstance)

    def tearDown(self):
        self.manager.close()
        self.temp.cleanup()

    def wait(self, identity):
        self.manager.entries[identity]['thread'].join(2)
        self.assertFalse(self.manager.entries[identity]['busy'])

    def test_parallel_profiles_same_gateway_and_target_are_independent(self):
        a = self.manager.add(profile())
        b = self.manager.add(profile(proxy_port=1082))
        self.manager.connect(a['id'], {'username': 'a', 'password': 'a-password'})
        self.manager.connect(b['id'], {'username': 'b', 'password': 'b-password'})
        self.wait(a['id']); self.wait(b['id'])
        self.assertNotEqual(a['id'], b['id'])
        self.manager.disconnect(a['id'])
        self.assertTrue(self.manager.entries[b['id']]['instance'].call('status')['engine_alive'])
        persisted = self.manager.path.read_text()
        self.assertNotIn('a-password', persisted)
        self.assertNotIn('b-password', persisted)
        self.assertEqual(0o600, self.manager.path.stat().st_mode & 0o777)

    def test_same_challenge_once_and_no_reauthentication(self):
        a = self.manager.add(profile())
        self.manager.connect(a['id'], {'username': 'u', 'password': 'p'})
        self.wait(a['id'])
        instance = self.manager.entries[a['id']]['instance']
        with self.assertRaises(AppError):
            self.manager.sms(a['id'], {'code': '123456', 'attempt_id': 'old', 'challenge_id': 'challenge'})
        body = {'code': '123456', 'attempt_id': 'attempt', 'challenge_id': 'challenge'}
        self.manager.sms(a['id'], body)
        self.wait(a['id'])
        with self.assertRaises(AppError):
            self.manager.sms(a['id'], body)
        self.assertEqual(['login', 'sms'], [c[0] for c in instance.calls])
        self.assertNotIn('123456', json.dumps(self.manager.state()))

    def test_duplicate_port_and_active_delete_rejected(self):
        a = self.manager.add(profile())
        with self.assertRaises(AppError):
            self.manager.add(profile())
        self.manager.connect(a['id'], {'username': 'u', 'password': 'p'})
        self.wait(a['id'])
        with self.assertRaises(AppError):
            self.manager.remove(a['id'])
        with self.assertRaises(AppError):
            self.manager.connect(a['id'], {'username': 'u', 'password': 'p'})
        self.manager.disconnect(a['id'])
        self.manager.remove(a['id'])
        self.assertEqual([], self.manager.profiles)

    def test_invalid_credential_does_not_create_instance(self):
        a = self.manager.add(profile())
        for secret in ['', 'a' * 128, 'x\0y']:
            with self.assertRaises(AppError):
                self.manager.connect(a['id'], {'username': 'u', 'password': secret})
        self.assertFalse(self.manager.entries)

    def test_reload_profiles(self):
        a = self.manager.add(profile())
        loaded = Manager(Path(self.temp.name), Path(self.temp.name), factory=FakeInstance)
        self.assertEqual(a, loaded.profiles[0])
        self.assertFalse(loaded.entries)


class HttpTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.manager = Manager(Path(self.temp.name), Path(self.temp.name), factory=FakeInstance)
        self.server = Server(self.manager)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.thread.join(2)
        self.manager.close();self.temp.cleanup()

    def request(self, path, method='GET', data=None, headers=None, authorized=True):
        connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=3)
        supplied = {'Content-Type': 'application/json'}
        if authorized:
            supplied['X-VPN-Token'] = self.server.token
        supplied.update(headers or {})
        connection.request(method, path, body=json.dumps(data) if data is not None else None, headers=supplied)
        response = connection.getresponse()
        result = response.status, dict(response.getheaders()), response.read()
        connection.close()
        return result

    def test_state_requires_authorization(self):
        self.assertEqual(401, self.request('/api/state', authorized=False)[0])
        self.assertEqual(200, self.request('/api/state')[0])

    def test_cross_origin_and_dns_rebinding_blocked(self):
        for headers in [{'Host': 'attacker.example'}, {'Origin': 'https://attacker.example'},
                        {'Sec-Fetch-Site': 'cross-site'}, {'Origin': 'http://127.0.0.1:9'}]:
            with self.subTest(headers=headers):
                self.assertEqual(403, self.request('/api/profiles', 'POST', profile(), headers)[0])
        self.assertFalse(self.manager.profiles)

    def test_secret_urls_and_traversal_rejected(self):
        self.assertEqual(400, self.request('/api/state?password=secret')[0])
        self.assertEqual(404, self.request('/../.runtime/state/server.json')[0])

    def test_cookie_bootstrap_and_native_flow(self):
        status, headers, _ = self.request('/api/session', 'POST', {})
        self.assertEqual(200, status)
        cookie = headers['Set-Cookie'].split(';')[0]
        status, _, data = self.request('/api/bootstrap', headers={'Cookie':cookie}, authorized=False)
        self.assertEqual(self.server.token, json.loads(data)['token'])
        status, _, data = self.request('/api/profiles', 'POST', profile())
        self.assertEqual(201,status)
        identity=json.loads(data)['id']
        status, _, _ = self.request(f'/api/profiles/{identity}/connect','POST',{'username':'u','password':'secret'})
        self.assertEqual(202,status)
        self.manager.entries[identity]['thread'].join(2)
        status, _, data = self.request('/api/state')
        self.assertNotIn(b'secret',data)
        self.assertEqual('awaiting_sms',json.loads(data)['profiles'][0]['status']['state'])
        self.assertEqual(409,self.request('/api/shutdown','POST',{})[0])


class NamespaceTests(unittest.TestCase):
    def test_mount_and_network_boundaries_in_command(self):
        command = bubblewrap_command(Path('/safe/session'),Path('/safe/vendor'),7)
        for flag in ['--unshare-user','--unshare-pid','--unshare-net','--unshare-ipc','--die-with-parent']:
            self.assertIn(flag,command)
        binds = [(command[i+1],command[i+2]) for i,arg in enumerate(command) if arg=='--bind']
        self.assertIn(('/safe/session/UniVPN','/usr/local/UniVPN'),binds)
        self.assertIn(('/safe/session/resolv.conf','/etc/resolv.conf'),binds)
        self.assertNotIn(('/usr/local/UniVPN','/usr/local/UniVPN'),binds)
        self.assertNotIn('sudo',command)
        self.assertNotIn('iptables',command)


if __name__ == '__main__':
    unittest.main()
