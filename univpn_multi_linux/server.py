"""Authenticated localhost web API. Boundary checks adapted from upstream (MIT)."""
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
import secrets
import threading
from urllib.parse import urlsplit

from .config import ROOT, AppError

APP_ID = 'univpn-multi-linux'


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, manager, port=0):
        super().__init__(('127.0.0.1', port), Handler)
        self.manager = manager
        self.token = secrets.token_urlsafe(32)
        self.cookie = secrets.token_urlsafe(32)
        self.origin = f'http://127.0.0.1:{self.server_port}'


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'

    def log_message(self, *_):
        pass

    def reply(self, status, data, content_type='application/json; charset=utf-8', cookie=False):
        body = json.dumps(data, ensure_ascii=False).encode() if isinstance(data, dict) else data
        self.send_response(status)
        for key, value in {
            'Content-Type': content_type, 'Content-Length': str(len(body)), 'Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY',
            'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        }.items():
            self.send_header(key, value)
        if cookie:
            self.send_header('Set-Cookie', f'vpn_session={self.server.cookie}; HttpOnly; SameSite=Strict; Path=/')
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def boundary(self):
        if self.client_address[0] != '127.0.0.1' or self.headers.get('Host') != self.server.origin[7:]:
            raise AppError('请求地址无效', 403)
        if self.headers.get('Origin') not in (None, self.server.origin):
            raise AppError('拒绝跨站请求', 403)
        if self.headers.get('Sec-Fetch-Site') not in (None, 'none', 'same-origin'):
            raise AppError('拒绝跨站请求', 403)
        parsed = urlsplit(self.path)
        if parsed.query or len(parsed.path) > 160:
            raise AppError('请求地址无效')
        return parsed.path

    def authorize(self):
        supplied = self.headers.get('X-VPN-Token', '')
        if not supplied.isascii() or not secrets.compare_digest(supplied, self.server.token):
            raise AppError('请通过启动器打开管理页面', 401)

    def body(self):
        if self.headers.get('Transfer-Encoding'):
            raise AppError('不支持此请求格式', 400)
        try:
            size = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            raise AppError('请求长度无效') from None
        if not 0 < size <= 16384:
            raise AppError('请求大小无效', 413)
        if self.headers.get_content_type() != 'application/json':
            raise AppError('请求格式应为 JSON', 415)
        self.connection.settimeout(5)
        try:
            result = json.loads(self.rfile.read(size))
            if not isinstance(result, dict):
                raise ValueError()
            return result
        except (ValueError, UnicodeError):
            raise AppError('请求内容无效') from None

    def handle_request(self, method):
        try:
            path = self.boundary()
            manager = self.server.manager
            if method == 'GET':
                if path == '/api/health':
                    return self.reply(200, {'app': APP_ID, 'version': '0.1.0'})
                if path == '/api/bootstrap':
                    cookie = SimpleCookie()
                    cookie.load(self.headers.get('Cookie', ''))
                    item = cookie.get('vpn_session')
                    value = item.value if item else ''
                    if not value.isascii() or not secrets.compare_digest(value, self.server.cookie):
                        raise AppError('请通过启动器打开管理页面', 401)
                    if self.headers.get('Sec-Fetch-Dest') not in (None, 'empty'):
                        raise AppError('请求来源无效', 403)
                    return self.reply(200, {'token': self.server.token})
                if path.startswith('/api/'):
                    self.authorize()
                    if path == '/api/state':
                        return self.reply(200, manager.state())
                    if path == '/api/environment':
                        return self.reply(200, manager.environment())
                filenames = {'/': 'index.html', '/app.js': 'app.js', '/style.css': 'style.css'}
                if path in filenames:
                    name = filenames[path]
                    mime = mimetypes.guess_type(name)[0] or 'application/octet-stream'
                    return self.reply(200, (ROOT / 'web' / name).read_bytes(), mime + '; charset=utf-8')
            elif method in ('POST', 'DELETE'):
                self.authorize()
                body = self.body()
                if method == 'POST' and path == '/api/session':
                    return self.reply(200, {'ok': True}, cookie=True)
                if method == 'POST' and path == '/api/profiles':
                    return self.reply(201, manager.add(body))
                if method == 'POST' and path == '/api/shutdown':
                    if manager.entries:
                        raise AppError('请先停止所有实例', 409)
                    self.reply(200, {'ok': True})
                    threading.Thread(target=self.server.shutdown, daemon=True).start()
                    return
                parts = path.strip('/').split('/')
                if len(parts) in (3, 4) and parts[:2] == ['api', 'profiles']:
                    identity = parts[2]
                    if method == 'DELETE' and len(parts) == 3:
                        return self.reply(200, manager.remove(identity))
                    if method == 'POST' and len(parts) == 4:
                        if parts[3] == 'connect':
                            return self.reply(202, manager.connect(identity, body))
                        if parts[3] == 'sms':
                            return self.reply(202, manager.sms(identity, body))
                        if parts[3] == 'disconnect':
                            return self.reply(200, manager.disconnect(identity))
                        if parts[3] == 'certificate-inspect':
                            return self.reply(200, manager.inspect_certificate(identity))
                        if parts[3] == 'certificate-accept':
                            return self.reply(200, manager.accept_certificate(identity, body))
                        if parts[3] == 'certificate-clear':
                            return self.reply(200, manager.clear_certificate(identity))
                        if parts[3] == 'credentials-forget':
                            return self.reply(200, manager.forget_credentials(identity))
                        if parts[3] == 'ssh-preview':
                            return self.reply(200, manager.configure_ssh(identity, body))
                        if parts[3] == 'ssh-save':
                            return self.reply(200, manager.configure_ssh(identity, body, save=True))
            raise AppError('未找到接口或页面', 404)
        except AppError as exc:
            self.reply(exc.status, {'error': str(exc)})
        except Exception:
            self.reply(500, {'error': '操作未完成，请检查连接状态'})

    def do_GET(self):
        self.handle_request('GET')

    def do_POST(self):
        self.handle_request('POST')

    def do_DELETE(self):
        self.handle_request('DELETE')

    def do_OPTIONS(self):
        self.reply(403, {'error': '拒绝跨站请求'})
