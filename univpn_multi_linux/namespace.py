"""Rootless bubblewrap + slirp lifecycle; no host route/firewall mutations."""
import json
import os
from pathlib import Path
import select
import shutil
import socket
import subprocess
import tempfile
import threading
import time

from .config import ROOT, AppError, atomic_json, private_dir
from .connection_diagnostics import archive_diagnostics

NAMESPACES = ('user', 'pid', 'net', 'mnt', 'ipc')


def slirp_binary():
    system = shutil.which('slirp4netns')
    local = ROOT / '.deps/root/usr/bin/slirp4netns'
    return system or (str(local) if local.is_file() else None)


def slirp_environment():
    env = dict(os.environ)
    if slirp_binary() == str(ROOT / '.deps/root/usr/bin/slirp4netns'):
        env['LD_LIBRARY_PATH'] = str(ROOT / '.deps/root/usr/lib/x86_64-linux-gnu')
    return env


def doctor(vendor):
    checks = {'linux': os.uname().sysname == 'Linux', 'amd64': os.uname().machine == 'x86_64',
              'bubblewrap': bool(shutil.which('bwrap')), 'slirp4netns': bool(slirp_binary()),
              'tun': Path('/dev/net/tun').exists(), 'python': Path('/usr/bin/python3').exists(),
              'ip': bool(shutil.which('ip')),
              'vendor': (vendor / 'usr/local/UniVPN/serviceclient/UniVPNCS').is_file()}
    checks['userns'] = False
    if checks['bubblewrap']:
        try:
            result = subprocess.run(['bwrap', '--unshare-user', '--uid', '0', '--gid', '0',
                                     '--unshare-net', '--ro-bind', '/', '/', '/usr/bin/true'],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
            checks['userns'] = result.returncode == 0
        except (OSError, subprocess.SubprocessError):
            pass
    return {'ok': all(checks.values()), 'checks': checks}


def bubblewrap_command(work, vendor, info_fd):
    command = ['bwrap', '--unshare-user', '--uid', '0', '--gid', '0', '--unshare-pid',
               '--unshare-net', '--unshare-ipc', '--unshare-uts', '--hostname', 'univpn',
               '--die-with-parent', '--new-session', '--cap-add', 'CAP_NET_ADMIN',
               '--cap-add', 'CAP_NET_RAW', '--info-fd', str(info_fd)]
    for path in ('/usr', '/bin', '/sbin', '/lib', '/lib64'):
        if Path(path).exists():
            command += ['--ro-bind', path, path]
    command += ['--proc', '/proc', '--ro-bind', '/sys', '/sys', '--dev', '/dev',
                '--dev-bind', '/dev/net/tun', '/dev/net/tun', '--tmpfs', '/tmp',
                '--tmpfs', '/run', '--tmpfs', '/root', '--dir', '/etc', '--dir', '/home',
                '--dir', '/var', '--symlink', '/run', '/var/run', '--symlink', '/tmp', '/var/tmp']
    for path in ('/etc/ssl', '/etc/ld.so.cache', '/etc/nsswitch.conf', '/etc/hosts',
                 '/etc/passwd', '/etc/group', '/etc/localtime', '/etc/os-release', '/etc/lsb-release'):
        if Path(path).exists():
            command += ['--ro-bind', path, path]
    command += ['--bind', str(work / 'resolv.conf'), '/etc/resolv.conf',
                '--ro-bind', str(ROOT / 'univpn_multi_linux'), '/app/univpn_multi_linux',
                '--bind', str(work), '/work',
                '--bind', str(work / 'UniVPN'), '/usr/local/UniVPN',
                '--ro-bind', str(vendor / 'lib/libgmcrypto.so'), '/opt/vendor/libgmcrypto.so',
                '--ro-bind', str(vendor / 'opt/gateway/vendor-sysconfig.ini'), '/opt/gateway/vendor-sysconfig.ini',
                '--clearenv', '--setenv', 'PATH', '/usr/sbin:/usr/bin:/sbin:/bin',
                '--setenv', 'HOME', '/root', '--setenv', 'USER', 'root',
                '--setenv', 'LANG', 'C.UTF-8', '--setenv', 'PYTHONPATH', '/app',
                '--setenv', 'PYTHONDONTWRITEBYTECODE', '1',
                '--setenv', 'LD_LIBRARY_PATH', '/usr/local/UniVPN/serviceclient:/opt/vendor',
                '--chdir', '/app', '/usr/bin/python3', '-m', 'univpn_multi_linux.worker']
    return command


def _read_json_fd(fd, process, timeout=10):
    data = b''
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if select.select([fd], [], [], .1)[0]:
            part = os.read(fd, 4096)
            if not part:
                break
            data += part
            try:
                return json.loads(data)
            except ValueError:
                pass
        if process.poll() is not None:
            break
    raise AppError('命名空间未能启动，请运行 doctor 检查')


class Instance:
    def __init__(self, profile, runtime, vendor):
        self.profile = profile
        self.runtime, self.vendor = runtime, vendor
        self.process = self.slirp = None
        self.work = None
        self._exit_write = None
        self._closed = False
        self.last_error = None
        self._launcher_thread = None

    def _launch(self, command, **kwargs):
        # PR_SET_PDEATHSIG tracks the creating THREAD. The short-lived login
        # thread must not be bwrap's parent: its return would SIGKILL the VPN.
        # Keep a credential-free owner alive until bwrap itself has exited.
        launched = threading.Event()
        failures = []

        def own_process():
            try:
                self.process = subprocess.Popen(command, **kwargs)
            except Exception as exc:
                failures.append(exc)
            finally:
                launched.set()
            if self.process is not None:
                self.process.wait()

        self._launcher_thread = threading.Thread(target=own_process, name='univpn-process-owner', daemon=True)
        self._launcher_thread.start()
        launched.wait()
        if failures:
            raise failures[0]

    @property
    def alive(self):
        return (not self._closed and self.process is not None and self.process.poll() is None
                and self.slirp is not None and self.slirp.poll() is None)

    def start(self):
        if not slirp_binary():
            raise AppError('缺少 slirp4netns，请先运行 tools/bootstrap.sh')
        self.work = Path(tempfile.mkdtemp(prefix='session-', dir=private_dir(self.runtime / 'sessions')))
        fds = []
        try:
            source = self.vendor / 'usr/local/UniVPN'
            shutil.copytree(source, self.work / 'UniVPN')
            for path in ('config', 'log', 'serviceclient/log'):
                (self.work / 'UniVPN' / path).mkdir(parents=True, exist_ok=True, mode=0o700)
            atomic_json(self.work / 'profile.json', self.profile)
            atomic_json(self.work / 'manifest.json', {'host_namespaces': {
                name: os.readlink('/proc/self/ns/' + name) for name in NAMESPACES}})
            (self.work / 'resolv.conf').write_text('nameserver 100.127.254.3\noptions timeout:2 attempts:2\n')
            read_fd, write_fd = os.pipe()
            fds += [read_fd, write_fd]
            # bwrap diagnostics do not carry credentials; workers never print them.
            with (self.work / 'launcher.log').open('wb') as log:
                self._launch(bubblewrap_command(self.work, self.vendor, write_fd),
                             pass_fds=(write_fd,), stdin=subprocess.DEVNULL,
                             stdout=log, stderr=log)
            os.close(write_fd)
            fds.remove(write_fd)
            metadata = _read_json_fd(read_fd, self.process)
            pid = metadata['child-pid']
            if type(pid) is not int or pid <= 1:
                raise AppError('无效的隔离进程')
            ready_read, ready_write = os.pipe()
            exit_read, self._exit_write = os.pipe()
            fds += [ready_read, ready_write, exit_read]
            with (self.work / 'network.log').open('wb') as log:
                self.slirp = subprocess.Popen([
                    slirp_binary(), '--configure', '--mtu=1400', '--cidr=100.127.254.0/24',
                    '--disable-host-loopback', '--ready-fd', str(ready_write),
                    '--exit-fd', str(exit_read), '--api-socket', str(self.work / 'slirp.sock'),
                    str(pid), 'tap0'], pass_fds=(ready_write, exit_read), env=slirp_environment(),
                    stdin=subprocess.DEVNULL, stdout=log, stderr=log)
            for fd in (ready_write, exit_read):
                os.close(fd)
                fds.remove(fd)
            if not select.select([ready_read], [], [], 10)[0] or os.read(ready_read, 1) != b'1':
                raise AppError('用户态网络启动失败')
            self._forward()
            (self.work / 'network-ready').touch(mode=0o600)
            deadline = time.monotonic() + 25
            while time.monotonic() < deadline:
                if (self.work / 'ready.json').exists() and self.alive:
                    return self
                if not self.alive or (self.work / 'failure.json').exists():
                    raise AppError('官方引擎初始化失败；可运行 self-test 获取无账号诊断')
                time.sleep(.1)
            raise AppError('官方引擎初始化超时')
        except BaseException:
            # Startup has not accepted credentials. Retain only bootstrap diagnostics.
            self.startup_diagnostics = {}
            for name in ('failure.json', 'launcher.log', 'network.log', 'native-start.log'):
                path = self.work / name
                if path.is_file():
                    self.startup_diagnostics[name] = path.read_text(errors='replace')[-2000:]
            self.close()
            raise
        finally:
            for fd in fds:
                os.close(fd)

    def _forward(self):
        request = {'execute': 'add_hostfwd', 'arguments': {
            'proto': 'tcp', 'host_addr': '127.0.0.1', 'host_port': self.profile['proxy_port'],
            'guest_addr': '100.127.254.100', 'guest_port': 1080}}
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(5)
            sock.connect(str(self.work / 'slirp.sock'))
            sock.sendall(json.dumps(request).encode() + b'\n')
            response = json.loads(sock.recv(8192))
        if 'error' in response:
            raise AppError('代理端口不可用，请换一个端口')

    def call(self, command, **body):
        if not self.alive:
            raise AppError('实例已结束，请重新连接', 409)
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(100 if command != 'status' else 3)
            sock.connect(str(self.work / 'control.sock'))
            sock.sendall(json.dumps({'command': command, **body}).encode() + b'\n')
            with sock.makefile('rb') as stream:
                raw = stream.readline(65537)
                if not raw.endswith(b'\n') or len(raw) > 65536:
                    raise AppError('后台返回无效响应', 502)
                return json.loads(raw)

    def close(self):
        if self._closed:
            return
        self._closed = True
        # Kill namespace init via bwrap. Kernel kills all of its descendants,
        # including detached vendor daemons; never use host-wide process names.
        for process in (self.process, self.slirp):
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
        if self._launcher_thread is not None:
            self._launcher_thread.join(timeout=2)
        if self._exit_write is not None:
            os.close(self._exit_write)
            self._exit_write = None
        if self.work is not None:
            try:
                archive_diagnostics(self.work / 'connection-events.json',
                                    private_dir(self.runtime / 'diagnostics') / (self.work.name + '.json'))
            except (OSError, ValueError, AppError):
                pass  # Cleanup must finish even when diagnostic storage is unavailable.
            shutil.rmtree(self.work, ignore_errors=True)
