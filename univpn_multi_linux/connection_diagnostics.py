"""Bounded local connection metadata; no credentials, endpoints or TCP payloads."""
from collections import deque
from datetime import datetime, timezone
import fcntl
import json
import socket
import struct
import threading

from .config import atomic_json

EVENTS = frozenset({'flow_opened', 'flow_closed', 'flow_rejected', 'probe_failed', 'probe_recovered'})
REASONS = frozenset({'handshake_failed', 'connection_rejected', 'socket_error', 'internal_error',
                     'proxy_stopped', 'session_unavailable', 'stream_finished', 'client_eof',
                     'upstream_eof', 'route_unavailable', 'connect_timeout', 'connect_error',
                     'banner_timeout', 'invalid_banner', 'probe_error'})


def session_usable(status, interface):
    """Established sockets remain VPN-bound; a failed target probe is not logout."""
    if not all(status.get(key) is True for key in ('authenticated', 'tunnel_started', 'engine_alive')):
        return False
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
            request = struct.pack('256s', interface.encode('ascii'))
            result = fcntl.ioctl(control.fileno(), 0x8913, request)  # SIOCGIFFLAGS, Linux.
            return bool(struct.unpack_from('H', result, 16)[0] & 1)  # IFF_UP.
    except (OSError, ValueError, UnicodeError, struct.error):
        return False


def sanitize_event(event, fields):
    if not isinstance(event, str) or event not in EVENTS:
        return None
    result = {'event': event}
    reason = fields.get('reason')
    if isinstance(reason, str) and reason in REASONS:
        result['reason'] = reason
    for key in ('flow_id', 'duration_ms', 'errno'):
        value = fields.get(key)
        if type(value) is int and 0 <= value <= 2**53:
            result[key] = value
    return result


class ConnectionDiagnostics:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.events = deque(maxlen=128)
        self.sequence = 0
        self.last_probe = None
        self.storage_failed = False

    def record(self, event, **fields):
        value = sanitize_event(event, fields)
        if value is None:
            return
        with self.lock:
            self.sequence += 1
            value.update(sequence=self.sequence, time=datetime.now(timezone.utc).isoformat())
            self.events.append(value)
            try:
                atomic_json(self.path, {'version': 1, 'events': list(self.events)})
                self.storage_failed = False
            except OSError:
                self.storage_failed = True

    def probe(self, ready, reason=None):
        with self.lock:
            changed = ready is not self.last_probe
            self.last_probe = ready
        if changed:
            self.record('probe_recovered' if ready else 'probe_failed', reason=reason)

    def snapshot(self):
        with self.lock:
            return {'version': 1, 'storage_failed': self.storage_failed,
                    'events': [dict(event) for event in self.events]}


def archive_diagnostics(source, destination):
    """Copy only this module's bounded metadata before a session is removed."""
    if not source.is_file() or source.stat().st_size > 131072:
        return
    raw = json.loads(source.read_text())
    if not isinstance(raw, dict) or not isinstance(raw.get('events'), list):
        return
    events = []
    for entry in raw['events'][-128:]:
        if not isinstance(entry, dict):
            continue
        event = sanitize_event(entry.get('event'), entry)
        if event is None:
            continue
        try:
            event['time'] = datetime.fromisoformat(entry['time']).isoformat()
        except (KeyError, TypeError, ValueError):
            continue
        events.append(event)
    atomic_json(destination, {'version': 1, 'events': events})
