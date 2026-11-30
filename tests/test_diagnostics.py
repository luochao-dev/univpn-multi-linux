import json
from pathlib import Path
import socket
import ssl
import tempfile
import unittest
from unittest.mock import Mock, patch

from univpn_multi_linux.diagnostics import CertificateDiagnostics, clean_failure
from univpn_multi_linux.manager import Manager
from univpn_multi_linux.vendor.gateway.certificate_policy import CertificatePolicyError
from univpn_multi_linux.vendor.gateway.native_auth import NativeAuth, NativeAuthError
from test_linux import FakeInstance, profile


def cert_error(code):
    error = ssl.SSLCertVerificationError('sensitive native message')
    error.verify_code = code
    return error


class CertificateDiagnosticTests(unittest.TestCase):
    def test_failure_classification_never_includes_exception_text(self):
        cases = [(cert_error(19), 'untrusted_chain'), (cert_error(10), 'expired'),
                 (cert_error(64), 'hostname_mismatch'), (cert_error(99), 'certificate_invalid'),
                 (socket.gaierror('sensitive'), 'dns_failed'), (TimeoutError('sensitive'), 'timeout'),
                 (ConnectionRefusedError('sensitive'), 'connection_refused'),
                 (OSError('sensitive'), 'connection_failed')]
        for error, reason in cases:
            with self.subTest(reason=reason):
                checker = CertificateDiagnostics()
                with patch('univpn_multi_linux.vendor.gateway.certificate_policy.socket.create_connection',
                           side_effect=error), self.assertRaises(CertificatePolicyError):
                    checker.verify('vpn.example.com', 443)
                self.assertEqual(reason, checker.failure['reason'])
                self.assertNotIn('sensitive', json.dumps(checker.failure))

    def test_untrusted_certificate_stops_before_any_native_authentication_rpc(self):
        engine = Mock(alive=True)
        engine.event_metadata.return_value = []
        checker = CertificateDiagnostics()
        auth = NativeAuth(engine, profile(), verifier=checker.verify)
        with patch('univpn_multi_linux.vendor.gateway.certificate_policy.socket.create_connection',
                   side_effect=cert_error(19)), self.assertRaises(NativeAuthError):
            auth.login('private-user', 'private-password')
        engine.call.assert_not_called()
        self.assertEqual('certificate_verification_failed', auth.status()['error'])
        self.assertEqual({'reason': 'untrusted_chain', 'verify_code': 19}, checker.failure)

    def test_only_allowlisted_metadata_can_be_retained(self):
        result = clean_failure({'error': 'certificate_verification_failed', 'password': 'secret',
                                'events': ['secret'], 'attempt_id': 'secret',
                                'certificate_diagnostic': {'reason': 'untrusted_chain',
                                                           'verify_code': 19, 'message': 'secret'}})
        self.assertEqual({'error': 'certificate_verification_failed',
                          'certificate_diagnostic': {'reason': 'untrusted_chain', 'verify_code': 19}}, result)
        self.assertIsNone(clean_failure({'error': 'arbitrary secret'}))


class FailurePersistenceTests(unittest.TestCase):
    def test_failure_survives_stop_restart_and_clears_on_new_attempt(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manager = Manager(root, root, factory=FakeInstance)
            reloaded = None
            try:
                saved = manager.add(profile())
                identity = saved['id']
                manager.connect(identity, {'username': 'u', 'password': 'secret'})
                manager.entries[identity]['thread'].join(2)
                manager.entries[identity]['instance'].status = {
                    'state': 'failed', 'error': 'certificate_verification_failed',
                    'password': 'secret', 'attempt_id': 'secret',
                    'certificate_diagnostic': {'reason': 'untrusted_chain', 'verify_code': 19}}
                manager.disconnect(identity)
                self.assertEqual('untrusted_chain', manager.state()['profiles'][0]['last_failure']
                                 ['certificate_diagnostic']['reason'])
                self.assertNotIn('secret', manager.failure_path.read_text())
                self.assertEqual(0o600, manager.failure_path.stat().st_mode & 0o777)
                reloaded = Manager(root, root, factory=FakeInstance)
                self.assertEqual(manager.failures, reloaded.failures)
                reloaded.connect(identity, {'username': 'u', 'password': 'secret'})
                reloaded.entries[identity]['thread'].join(2)
                self.assertIsNone(reloaded.state()['profiles'][0]['last_failure'])
                self.assertEqual({}, json.loads(reloaded.failure_path.read_text()))
            finally:
                manager.close()
                if reloaded:
                    reloaded.close()
