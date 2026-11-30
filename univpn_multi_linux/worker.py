"""One PID/network/mount/user namespace; all vendor descendants die with it."""
import json
import os
from pathlib import Path
import signal
import socket
import socketserver
import subprocess
import threading
import time

from .config import atomic_json, engine_config, validate
from .connection_diagnostics import ConnectionDiagnostics, session_usable
from .diagnostics import CertificateDiagnostics
from .vendor.gateway.certificate_policy import CertificatePolicyError
from .vendor.gateway.native_engine import NativeEngine
from .vendor.gateway.native_auth import NativeAuth
from .vendor.gateway.socks_proxy import SocksProxy


class NamespaceEngine(NativeEngine):
    @staticmethod
    def _check_isolation():
        manifest = json.loads(Path('/work/manifest.json').read_text())
        if os.geteuid() != 0:
            raise RuntimeError('namespaced root required')
        for name in ('user', 'pid', 'net', 'mnt', 'ipc'):
            if os.readlink('/proc/self/ns/' + name) == manifest['host_namespaces'][name]:
                raise RuntimeError('namespace isolation not established')
        # Mounts below must be separate from the host, not simply writable binds.
        for name in ('/tmp', '/run', '/root'):
            if not Path(name).is_mount():
                raise RuntimeError('private filesystem not established')


def probe(config, diagnostics=None):
    target, dev = config['probe'], config['vpn_interface']
    stage = 'route'
    def result(ready, reason=None):
        if diagnostics is not None:
            diagnostics.probe(ready, reason)
        return ready
    try:
        route = subprocess.run(['ip', '-j', 'route', 'get', target['host']],
                               capture_output=True, text=True, check=True, timeout=2)
        routes = json.loads(route.stdout)
        if len(routes) != 1 or routes[0].get('dev') != dev:
            return result(False, 'route_unavailable')
        stage = 'connect'
        with socket.socket() as conn:
            conn.settimeout(2)
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode() + b'\0')
            conn.connect((target['host'], target['port']))
            stage = 'banner'
            expected = b'SSH-2.0-'
            prefix = b''
            deadline = time.monotonic() + 2
            while len(prefix) < len(expected):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return result(False, 'banner_timeout')
                conn.settimeout(remaining)
                part = conn.recv(len(expected) - len(prefix))
                if not part:
                    return result(False, 'invalid_banner')
                prefix += part
                if not expected.startswith(prefix):
                    return result(False, 'invalid_banner')
            return result(True)
    except TimeoutError:
        return result(False, 'banner_timeout' if stage == 'banner' else 'connect_timeout')
    except (OSError, ValueError, subprocess.SubprocessError):
        return result(False, 'route_unavailable' if stage == 'route' else 'connect_error')


def main():
    os.umask(0o077)
    # Do not create a core file containing authentication payloads.
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    work = Path('/work')
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    engine = proxy = server = None
    phase = 'bootstrap'
    try:
        config = engine_config(validate(json.loads((work / 'profile.json').read_text())))
        deadline = time.monotonic() + 25
        while not (work / 'network-ready').exists():
            if stop.wait(.05) or time.monotonic() > deadline:
                raise RuntimeError('network_start_timeout')
        engine = NamespaceEngine(config).start()
        phase = 'running'
        certificates = CertificateDiagnostics()
        diagnostics = ConnectionDiagnostics(work / 'connection-events.json')
        auth = NativeAuth(engine, config, verifier=certificates.verify,
                          probe=lambda c: probe(c, diagnostics))
        proxy = SocksProxy(config, lambda: auth.status()['data_plane_ready'],
                           flow_ready=lambda: session_usable(auth.status(), config['vpn_interface']),
                           event_sink=diagnostics.record).start()

        def status():
            result = auth.status()
            if result.get('error') == 'certificate_verification_failed' and certificates.failure:
                result['certificate_diagnostic'] = dict(certificates.failure)
            result['connection_diagnostics'] = diagnostics.snapshot()
            return result

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                self.connection.settimeout(100)
                try:
                    raw = self.rfile.readline(8193)
                    if len(raw) > 8192 or not raw.endswith(b'\n'):
                        raise ValueError()
                    request = json.loads(raw)
                    command = request['command']
                    if command == 'status':
                        result = status()
                    elif command == 'check_certificate' and auth.status()['state'] == 'idle':
                        # TLS only: never invokes an authentication RPC or changes trust.
                        checker = CertificateDiagnostics()
                        try:
                            checker.verify(config['gateway'], config['port'],
                                           approved_sha256=config.get('approved_certificate_sha256'))
                            result = {'ok': True}
                        except CertificatePolicyError:
                            result = {'ok': False, 'error': 'certificate_verification_failed',
                                      'certificate_diagnostic': checker.failure}
                    elif command == 'diagnose' and auth.status()['state'] == 'idle':
                        # Local pre-authentication self-test; no target or command input.
                        subprocess.run(['ip', 'tuntap', 'add', 'dev', 'umprobe0', 'mode', 'tun'],
                                       check=True, capture_output=True, timeout=3)
                        try:
                            result = {'tun_creation': True, 'namespaces': {
                                n: os.readlink('/proc/self/ns/' + n) for n in ('net', 'pid', 'mnt', 'user')},
                                'routes': json.loads(subprocess.check_output(['ip', '-j', 'route'], timeout=3))}
                        finally:
                            subprocess.run(['ip', 'link', 'del', 'umprobe0'], check=True,
                                           capture_output=True, timeout=3)
                    elif command == 'login':
                        result = auth.login(request['username'], request['password'])
                    elif command == 'sms':
                        result = auth.sms(request['attempt_id'], request['challenge_id'], request['code'])
                    else:
                        raise ValueError()
                except Exception:
                    # Status is sanitized by NativeAuth; never echo request/exception.
                    result = {**status(), 'control_error': '认证操作未完成，请检查状态'}
                try:
                    self.wfile.write(json.dumps(result).encode() + b'\n')
                except OSError:
                    pass

        class Server(socketserver.ThreadingUnixStreamServer):
            daemon_threads = True
            block_on_close = False

            def handle_error(self, *_):
                pass

        server = Server(str(work / 'control.sock'), Handler)
        os.chmod(work / 'control.sock', 0o600)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        atomic_json(work / 'ready.json', {'ready': True, 'engine_alive': engine.alive})
        while not stop.wait(2):
            if not engine.alive:
                raise RuntimeError('engine_exited')
            auth.health()
    except Exception as exc:
        # Only exception class is persisted; vendor messages may contain secrets.
        atomic_json(work / 'failure.json', {'error': '引擎启动或运行失败', 'type': type(exc).__name__,
                                          'phase': phase,
                                          'detail': str(exc)[:300] if phase == 'bootstrap' else ''})
        return 1
    finally:
        if proxy:
            proxy.close()
        if server:
            server.shutdown()
            server.server_close()
        if engine:
            engine.close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
