import argparse
import fcntl
import json
import os
from pathlib import Path
import signal
import socket
import sys
import threading
import urllib.request
import webbrowser

from .config import ROOT, AppError, atomic_json, private_dir
from .manager import Manager
from .namespace import Instance, doctor
from .server import Server, APP_ID


def self_test(runtime, vendor):
    """No external authentication: two real engines, independent IPC and teardown."""
    instances = []
    diagnostics = []
    reserved = []
    before = {name: os.readlink('/proc/self/ns/' + name) for name in ('net', 'pid', 'mnt')}
    try:
        # Reserve distinct ephemeral ports until all have been chosen.
        for _ in range(2):
            s = socket.socket()
            s.bind(('127.0.0.1', 0))
            reserved.append(s)
        ports = [s.getsockname()[1] for s in reserved]
        for s in reserved:
            s.close()
        for index, port in enumerate(ports):
            profile = {'name': f'Self-test {index + 1}', 'gateway': 'vpn.example.com', 'port': 443,
                       'proxy_port': port, 'allowed_cidrs': ['192.0.2.10/32'],
                       'probe': {'host': '192.0.2.10', 'port': 22}}
            instance = Instance(profile, runtime, vendor)
            instances.append(instance)
            try:
                # Mirror the web manager: startup runs in a short-lived thread.
                # bwrap must survive that thread exiting before SMS submission.
                startup_errors = []

                def start_instance():
                    try:
                        instance.start()
                    except Exception as exc:
                        startup_errors.append(exc)

                starter = threading.Thread(target=start_instance)
                starter.start()
                starter.join(timeout=45)
                assert not starter.is_alive(), 'startup did not complete'
                if startup_errors:
                    raise startup_errors[0]
                assert instance._launcher_thread.is_alive(), 'process owner exited'
            except Exception:
                print(json.dumps(getattr(instance, 'startup_diagnostics', {}), ensure_ascii=False))
                raise
            state = instance.call('status')
            assert state['engine_alive'] and state['state'] == 'idle'
            assert not state['authenticated'] and not state['data_plane_ready']
            diagnostics.append(instance.call('diagnose'))
            assert diagnostics[-1].get('tun_creation') is True
            with socket.create_connection(('127.0.0.1', port), timeout=3) as s:
                s.settimeout(3)
                s.sendall(b'\x05\x01\x00')
                assert s.recv(2) == b'\x05\x00'
                s.sendall(b'\x05\x01\x00\x01' + socket.inet_aton('192.0.2.10') + b'\x00\x16')
                data = s.recv(10)
                assert len(data) >= 2 and data[:2] == b'\x05\x02', repr(data)
        instances[0].close()
        assert instances[1].call('status')['engine_alive']
        for name in ('net', 'pid', 'mnt', 'user'):
            assert diagnostics[0]['namespaces'][name] != diagnostics[1]['namespaces'][name]
        assert before == {name: os.readlink('/proc/self/ns/' + name) for name in before}
        print('PASS: 登录启动线程退出后两套真实引擎仍存活；TUN 创建通过；隔离空间各自独立；代理未认证拒绝流量；停止 A 后 B 仍存活；宿主命名空间未变化。')
        return 0
    finally:
        for s in reserved:
            s.close()
        for instance in instances:
            instance.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description='UniVPN Multi Linux — 无 Docker 多连接与短信认证')
    parser.add_argument('--state-dir', type=Path, default=ROOT / '.runtime/state')
    parser.add_argument('--vendor-dir', type=Path, default=ROOT / '.runtime/vendor')
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('doctor')
    sub.add_parser('prepare', help='下载并校验独立官方引擎；不执行安装器')
    sub.add_parser('self-test', help='启动两套引擎但不登录，不触发短信')
    serve = sub.add_parser('serve')
    serve.add_argument('--port', type=int, default=0)
    serve.add_argument('--open', action='store_true')
    args = parser.parse_args(argv)
    os.umask(0o077)
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    runtime = private_dir(args.state_dir)
    vendor = args.vendor_dir.absolute()
    if args.command == 'doctor':
        result = doctor(vendor)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result['ok'] else 1
    if args.command == 'prepare':
        from .vendor.gateway.vendor_runtime import prepare_vendor
        print(json.dumps(prepare_vendor(ROOT / '.runtime/cache', vendor)))
        return 0
    if args.command == 'self-test':
        return self_test(runtime, vendor)
    lock = (runtime / 'manager.lock').open('a')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        info = json.loads((runtime / 'server.json').read_text())
        with urllib.request.urlopen(info['origin'] + '/api/health', timeout=2) as response:
            if json.load(response).get('app') != APP_ID:
                raise AppError('已有后台无法验证')
        url = info['origin'] + '/#' + info['token']
        if args.open:
            webbrowser.open(url)
        print(url)
        return 0
    manager = Manager(runtime, vendor)
    server = Server(manager, args.port)
    atomic_json(runtime / 'server.json', {'origin': server.origin, 'token': server.token, 'pid': os.getpid()})
    url = server.origin + '/#' + server.token
    print('UniVPN Multi Linux 管理页面：' + url, flush=True)
    print('账号密码默认保存在本机私有目录，短信不保存；Ctrl+C 会停止本程序管理的实例。', flush=True)
    if args.open:
        webbrowser.open(url)
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: threading.Thread(target=server.shutdown, daemon=True).start())
    try:
        server.serve_forever()
    finally:
        server.server_close()
        manager.close()
        (runtime / 'server.json').unlink(missing_ok=True)
        lock.close()
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (AppError, OSError, ValueError) as exc:
        print(f'未完成：{exc}', file=sys.stderr)
        raise SystemExit(1)
