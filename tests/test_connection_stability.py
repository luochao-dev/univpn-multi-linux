import json
from pathlib import Path
import socket
import struct
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, Mock, patch

import test_vendor_socks_proxy as fixtures
from univpn_multi_linux.connection_diagnostics import (
    ConnectionDiagnostics, archive_diagnostics, session_usable)
from univpn_multi_linux.vendor.gateway.socks_proxy import SocksProxy
from univpn_multi_linux.worker import probe


class FlowStabilityTests(unittest.TestCase):
    client = fixtures.SocksProxyTests.client
    request = fixtures.SocksProxyTests.request
    use_echo = fixtures.SocksProxyTests.use_echo

    def setUp(self):
        self.ready = threading.Event()
        self.ready.set()
        self.session = threading.Event()
        self.session.set()
        self.events = []
        self.closed = threading.Event()

        def event_sink(event, **fields):
            self.events.append({'event': event, **fields})
            if event == 'flow_closed':
                self.closed.set()

        self.proxy = SocksProxy({'allowed_cidrs': ['127.0.0.1/32'], 'vpn_interface': 'vpn0'},
                               self.ready.is_set, host='127.0.0.1', port=0,
                               flow_ready=self.session.is_set, event_sink=event_sink)
        self.addCleanup(self.proxy.close)
        self.dial = Mock(side_effect=AssertionError('unexpected dial'))
        self.proxy._dial = self.dial
        self.proxy.start()

    def test_probe_failure_preserves_established_stream_but_denies_new_connections(self):
        server = self.use_echo()
        channel, reply = self.request(fixtures.ipv4_request(*server.address))
        self.assertEqual(0, reply[1])
        self.ready.clear()
        # Cover multiple watcher polls, including a probe outage longer than one cycle.
        for _ in range(4):
            time.sleep(.12)
            channel.sendall(b'private-TCP-payload')
            self.assertEqual(b'private-TCP-payload', fixtures.receive(channel, 19))
        _, denied = self.request(fixtures.ipv4_request(*server.address))
        self.assertEqual(2, denied[1])
        self.ready.set()
        fresh, accepted = self.request(fixtures.ipv4_request(*server.address))
        self.assertEqual(0, accepted[1])
        fresh.sendall(b'ok')
        self.assertEqual(b'ok', fixtures.receive(fresh, 2))
        self.assertNotIn('private-TCP-payload', json.dumps(self.events))

    def test_session_loss_still_closes_existing_flow_and_records_cause(self):
        server = self.use_echo()
        channel, reply = self.request(fixtures.ipv4_request(*server.address))
        self.assertEqual(0, reply[1])
        channel.sendall(b'ok')
        self.assertEqual(b'ok', fixtures.receive(channel, 2))
        self.session.clear()
        channel.settimeout(1)
        try:
            self.assertEqual(b'', channel.recv(1))
        except ConnectionResetError:
            pass
        self.assertTrue(self.closed.wait(1))
        self.assertEqual('session_unavailable', self.events[-1]['reason'])

    def test_client_eof_is_distinguished_from_proxy_shutdown(self):
        server = self.use_echo()
        channel, reply = self.request(fixtures.ipv4_request(*server.address))
        self.assertEqual(0, reply[1])
        channel.shutdown(socket.SHUT_WR)
        self.assertEqual(b'', channel.recv(1))
        self.assertTrue(self.closed.wait(1))
        self.assertEqual('client_eof', self.events[-1]['reason'])

    def test_diagnostic_failure_cannot_interrupt_stream(self):
        self.proxy._event_sink = Mock(side_effect=OSError('private-message'))
        server = self.use_echo()
        channel, reply = self.request(fixtures.ipv4_request(*server.address))
        self.assertEqual(0, reply[1])
        channel.sendall(b'ok')
        self.assertEqual(b'ok', fixtures.receive(channel, 2))


class ConnectionDiagnosticTests(unittest.TestCase):
    def test_probe_accepts_split_tcp_banner_and_records_timeout_without_payload(self):
        config = {'vpn_interface': 'vpn0', 'probe': {'host': '192.0.2.10', 'port': 22}}
        context = MagicMock()
        connection = context.__enter__.return_value
        connection.recv.side_effect = [b'SSH-', b'2.', b'0-']
        diagnostics = Mock()
        with (patch('univpn_multi_linux.worker.subprocess.run', return_value=Mock(stdout='[{"dev":"vpn0"}]')),
              patch('univpn_multi_linux.worker.socket.socket', return_value=context)):
            self.assertTrue(probe(config, diagnostics))
            diagnostics.probe.assert_called_with(True, None)
            connection.recv.side_effect = [b'SSH-', TimeoutError('private socket message')]
            self.assertFalse(probe(config, diagnostics))
            diagnostics.probe.assert_called_with(False, 'banner_timeout')

    def test_authentication_engine_and_link_are_all_required(self):
        status = {'authenticated': True, 'engine_alive': True, 'tunnel_started': True,
                  'data_plane_ready': False}
        link = bytearray(256)
        struct.pack_into('H', link, 16, 1)
        with patch('univpn_multi_linux.connection_diagnostics.fcntl.ioctl', return_value=bytes(link)) as ioctl:
            self.assertTrue(session_usable(status, 'cnem_vnic'))
            for key in ('authenticated', 'engine_alive', 'tunnel_started'):
                self.assertFalse(session_usable({**status, key: False}, 'cnem_vnic'))
            self.assertEqual(1, ioctl.call_count)
        with patch('univpn_multi_linux.connection_diagnostics.fcntl.ioctl', return_value=bytes(256)):
            self.assertFalse(session_usable(status, 'cnem_vnic'))
        with patch('univpn_multi_linux.connection_diagnostics.fcntl.ioctl', side_effect=OSError()):
            self.assertFalse(session_usable(status, 'cnem_vnic'))

    def test_probe_transitions_and_bounded_allowlisted_private_archive(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'connection-events.json'
            log = ConnectionDiagnostics(path)
            log.probe(True)
            log.probe(True)
            log.probe(False, 'banner_timeout')
            log.probe(False, 'banner_timeout')
            log.probe(True)
            self.assertEqual(['probe_recovered', 'probe_failed', 'probe_recovered'],
                             [entry['event'] for entry in log.snapshot()['events']])
            log.record('flow_closed', reason='socket_error', errno=104, password='secret', payload='secret')
            self.assertNotIn('secret', path.read_text())
            self.assertEqual(0o600, path.stat().st_mode & 0o777)
            for i in range(140):
                log.record('flow_opened', flow_id=i)
            self.assertEqual(128, len(log.snapshot()['events']))
            raw = json.loads(path.read_text())
            raw['password'] = 'secret'
            raw['events'][-1]['payload'] = 'secret'
            path.write_text(json.dumps(raw))
            archived = Path(directory) / 'archived.json'
            archive_diagnostics(path, archived)
            self.assertNotIn('secret', archived.read_text())
            self.assertEqual(128, len(json.loads(archived.read_text())['events']))
            self.assertEqual(0o600, archived.stat().st_mode & 0o777)

    def test_disk_failure_keeps_in_memory_diagnostics(self):
        with tempfile.TemporaryDirectory() as directory:
            log = ConnectionDiagnostics(Path(directory) / 'connection-events.json')
            with patch('univpn_multi_linux.connection_diagnostics.atomic_json', side_effect=OSError('secret')):
                log.record('flow_closed', reason='socket_error', errno=104)
            self.assertTrue(log.snapshot()['storage_failed'])
            self.assertEqual(104, log.snapshot()['events'][0]['errno'])
            self.assertNotIn('secret', json.dumps(log.snapshot()))
