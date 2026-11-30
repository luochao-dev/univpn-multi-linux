import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from univpn_multi_linux.config import AppError
from univpn_multi_linux.manager import Manager
import test_linux
from test_linux import FakeInstance, profile


class CertificateReviewTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.manager = Manager(self.root, self.root, factory=FakeInstance)
        self.a = self.manager.add(profile())['id']
        self.b = self.manager.add(profile(proxy_port=1082))['id']
        self.inspector = patch('univpn_multi_linux.manager.inspect_gateway_certificate', return_value='ab' * 32)
        self.inspect = self.inspector.start()

    def tearDown(self):
        self.inspector.stop()
        self.manager.close()
        self.temp.cleanup()

    def body(self, review):
        return {**review, 'accept_untrusted_certificate': True}

    def test_inspection_does_not_trust_or_authenticate_and_accept_is_per_profile(self):
        before = self.manager.path.read_bytes()
        review = self.manager.inspect_certificate(self.a)
        self.assertEqual(before, self.manager.path.read_bytes())
        self.assertFalse(self.manager.entries)
        self.manager.accept_certificate(self.a, self.body(review))
        self.assertEqual('ab' * 32, self.manager._profile(self.a)['approved_certificate_sha256'])
        self.assertNotIn('approved_certificate_sha256', self.manager._profile(self.b))
        self.assertFalse(self.manager.entries)
        self.assertEqual(0o600, self.manager.path.stat().st_mode & 0o777)
        self.assertNotIn('review_id', self.manager.path.read_text())
        loaded = Manager(self.root, self.root, factory=FakeInstance)
        self.assertEqual('ab' * 32, loaded._profile(self.a)['approved_certificate_sha256'])
        loaded.close()
        self.manager.clear_certificate(self.a)
        self.assertNotIn('approved_certificate_sha256', self.manager._profile(self.a))

    def test_explicit_consent_matching_digest_and_review_id_required(self):
        review = self.manager.inspect_certificate(self.a)
        for extra in [{'accept_untrusted_certificate': False}, {'accept_untrusted_certificate': 'true'},
                      {'sha256': 'cd' * 32}, {'review_id': 'stale'}]:
            with self.subTest(extra=extra), self.assertRaises(AppError):
                self.manager.accept_certificate(self.a, {**self.body(review), **extra})
        with self.assertRaises(AppError):
            self.manager.accept_certificate(self.b, self.body(review))
        self.assertNotIn('approved_certificate_sha256', self.manager._profile(self.a))
        self.manager.accept_certificate(self.a, self.body(review))
        with self.assertRaises(AppError):
            self.manager.accept_certificate(self.a, self.body(review))

    def test_expired_or_superseded_reviews_cannot_be_accepted(self):
        old = self.manager.inspect_certificate(self.a)
        self.manager.inspect_certificate(self.a)
        with self.assertRaises(AppError):
            self.manager.accept_certificate(self.a, self.body(old))
        review = self.manager.inspect_certificate(self.a)
        self.manager.certificate_reviews[self.a]['expires_at'] = 0
        with self.assertRaises(AppError):
            self.manager.accept_certificate(self.a, self.body(review))

    def test_inspection_of_changed_cert_does_not_replace_accepted_digest(self):
        review = self.manager.inspect_certificate(self.a)
        self.manager.accept_certificate(self.a, self.body(review))
        self.inspect.return_value = 'cd' * 32
        changed = self.manager.inspect_certificate(self.a)
        self.assertEqual('cd' * 32, changed['sha256'])
        self.assertEqual('ab' * 32, self.manager._profile(self.a)['approved_certificate_sha256'])
        self.inspect.side_effect = OSError('private exception')
        with self.assertRaisesRegex(AppError, '无法读取网关证书'):
            self.manager.inspect_certificate(self.a)
        self.assertEqual('ab' * 32, self.manager._profile(self.a)['approved_certificate_sha256'])
        self.assertNotIn(self.a, self.manager.certificate_reviews)

    def test_active_connection_rejects_trust_changes_and_invalidates_old_review(self):
        review = self.manager.inspect_certificate(self.a)
        self.manager.connect(self.a, {'username': 'test', 'password': 'not-sent-to-network'})
        self.manager.entries[self.a]['thread'].join(2)
        for action in (lambda: self.manager.inspect_certificate(self.a),
                       lambda: self.manager.accept_certificate(self.a, self.body(review)),
                       lambda: self.manager.clear_certificate(self.a)):
            with self.assertRaises(AppError):
                action()
        self.manager.disconnect(self.a)
        with self.assertRaises(AppError):
            self.manager.accept_certificate(self.a, self.body(review))

    def test_revoke_during_fetch_invalidates_in_flight_review(self):
        started, finish = threading.Event(), threading.Event()
        failures = []

        def delayed(*args):
            started.set()
            finish.wait(3)
            return 'ab' * 32

        def inspect():
            try:
                self.manager.inspect_certificate(self.a)
            except AppError as exc:
                failures.append(exc.status)

        self.inspect.side_effect = delayed
        thread = threading.Thread(target=inspect)
        thread.start()
        try:
            self.assertTrue(started.wait(2))
            self.manager.clear_certificate(self.a)
        finally:
            finish.set()
            thread.join(3)
        self.assertEqual([409], failures)
        self.assertNotIn(self.a, self.manager.certificate_reviews)


class CertificateHttpTests(unittest.TestCase):
    setUp = test_linux.HttpTests.setUp
    tearDown = test_linux.HttpTests.tearDown
    request = test_linux.HttpTests.request

    def test_review_api_requires_authentication_and_explicit_consent(self):
        identity = self.manager.add(profile())['id']
        prefix = f'/api/profiles/{identity}/certificate-'
        with patch('univpn_multi_linux.manager.inspect_gateway_certificate', return_value='ab' * 32) as inspect:
            self.assertEqual(401, self.request(prefix + 'inspect', 'POST', {}, authorized=False)[0])
            self.assertEqual(403, self.request(prefix + 'inspect', 'POST', {},
                                              headers={'Origin': 'https://attacker.example'})[0])
            inspect.assert_not_called()
            code, _, raw = self.request(prefix + 'inspect', 'POST', {})
            self.assertEqual(200, code)
            review = json.loads(raw)
            self.assertEqual(400, self.request(prefix + 'accept', 'POST', review)[0])
            body = {**review, 'accept_untrusted_certificate': True}
            self.assertEqual(200, self.request(prefix + 'accept', 'POST', body)[0])
            self.assertEqual(200, self.request(prefix + 'clear', 'POST', {})[0])
            self.assertNotIn('approved_certificate_sha256', self.manager._profile(identity))
