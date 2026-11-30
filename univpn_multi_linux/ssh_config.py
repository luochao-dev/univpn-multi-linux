"""Preview and install bounded SSH entries without changing unrelated entries."""
import getpass
import hashlib
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import tempfile
import threading
import uuid

from .config import AppError, validate

LOCK = threading.Lock()


class SSHConfig:
    def __init__(self, home=None):
        self.directory = (Path.home() if home is None else Path(home)) / '.ssh'
        self.path = self.directory / 'config'

    def _read(self):
        for path, directory in ((self.directory, True), (self.path, False)):
            if not path.exists() and not path.is_symlink():
                continue
            info = path.lstat()
            valid = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
            if not valid or info.st_uid != os.getuid() or info.st_mode & 0o022:
                raise AppError('SSH 配置目录和文件必须属于当前用户，不能是符号链接或允许其他用户写入')
            if not directory and info.st_size > 1024 * 1024:
                raise AppError('SSH 配置文件过大，请手动配置')
        raw = self.path.read_bytes() if self.path.exists() else None
        try:
            text = raw.decode('utf-8') if raw is not None else ''
            if '\0' in text:
                raise ValueError()
        except (UnicodeError, ValueError):
            raise AppError('SSH 配置不是有效的 UTF-8 文本，请手动配置') from None
        revision = hashlib.sha256(b'missing' if raw is None else b'exists\0' + raw).hexdigest()
        return raw, text, revision

    @staticmethod
    def _effective(path, host):
        try:
            run = subprocess.run(['ssh', '-G', '-F', str(path), host],
                                 capture_output=True, text=True, timeout=5, check=True)
        except (OSError, subprocess.SubprocessError):
            raise AppError('SSH 配置检查失败，请检查现有配置及 ssh 是否已安装') from None
        return dict(line.split(' ', 1) for line in run.stdout.splitlines() if ' ' in line)

    def _plan(self, profile, username):
        config = validate(profile)
        owner = str(uuid.UUID(profile['id']))
        raw, original, revision = self._read()
        host, port = config['probe']['host'], config['probe']['port']
        effective = self._effective(self.path if raw is not None else Path('/dev/null'), host)
        if username is None:
            username = effective.get('user') or getpass.getuser()
        if not isinstance(username, str) or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}\$?', username):
            raise AppError('SSH 用户名只能包含字母、数字、下划线、点、@、连字符及末尾的 $')
        if not os.access('/usr/bin/nc', os.X_OK):
            raise AppError('缺少 /usr/bin/nc，请安装 netcat-openbsd')
        proxy = f'/usr/bin/nc -X 5 -x 127.0.0.1:{config["proxy_port"]} %h %p'
        snippet = (f'Host {host}\n    HostName {host}\n    User {username}\n'
                   f'    Port {port}\n    ProxyCommand {proxy}\n'
                   '    ServerAliveInterval 60\n    ServerAliveCountMax 3\n')
        begin, end = f'# BEGIN UniVPN Multi SSH {host}', f'# END UniVPN Multi SSH {host}'
        # Restore global scope for any original settings before the first Host.
        block = f'{begin}\n# Profile: {owner}\n{snippet}Host *\n{end}\n'
        expression = re.compile(r'^' + re.escape(begin) + r'\n.*?^' + re.escape(end) + r'\n?', re.M | re.S)
        matches = list(expression.finditer(original))
        managed = None
        if begin in original or end in original:
            if len(matches) != 1 or original.count(begin) != 1 or original.count(end) != 1:
                raise AppError('此主机的工具管理标记不完整，请先检查 SSH 配置', 409)
            managed = matches[0]
            if f'\n# Profile: {owner}\n' not in managed.group():
                raise AppError('此 SSH 地址已由另一条 VPN 管理，不能同时绑定两条连接', 409)
        expected = {'hostname': host, 'user': username, 'port': str(port), 'proxycommand': proxy}
        if all(effective.get(k) == v for k, v in expected.items()):
            candidate, mode = original, 'unchanged'
        elif managed:
            candidate = original[:managed.start()] + block + original[managed.end():]
            mode = 'update'
        else:
            for line in original.splitlines():
                header = re.match(r'^\s*Host(?:\s+|=)(.*)$', line, re.I)
                if header and host in shlex.split(header[1], comments=True):
                    raise AppError('此主机已有不同的手动 SSH 配置，请先手动调整；原文件未更改', 409)
            candidate, mode = block + original, 'install'
        return {'host': host, 'username': username, 'port': port, 'snippet': snippet,
                'command': f'ssh {host}', 'mode': mode, 'revision': revision}, raw, candidate

    def preview(self, profile, username=None):
        with LOCK:
            return self._plan(profile, username)[0]

    def install(self, profile, username, revision):
        with LOCK:
            plan, original, candidate = self._plan(profile, username)
            if revision != plan['revision']:
                raise AppError('SSH 配置已变化，请重新预览后保存', 409)
            if plan['mode'] == 'unchanged':
                return {'ok': True, 'changed': False, 'command': plan['command'], 'backup': None}
            self.directory.mkdir(mode=0o700, exist_ok=True)
            temporary = None
            try:
                with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=self.directory, delete=False) as f:
                    temporary = Path(f.name)
                    f.write(candidate)
                    f.flush()
                    os.fsync(f.fileno())
                effective = self._effective(temporary, plan['host'])
                expected = {'hostname': plan['host'], 'user': plan['username'], 'port': str(plan['port']),
                            'proxycommand': f'/usr/bin/nc -X 5 -x 127.0.0.1:{profile["proxy_port"]} %h %p'}
                if any(effective.get(k) != v for k, v in expected.items()):
                    raise AppError('现有 SSH 规则覆盖了新配置，请手动调整；原文件未更改', 409)
                if self._read()[2] != revision:
                    raise AppError('SSH 配置已变化，请重新预览后保存', 409)
                backup = None
                if original is not None:
                    backup = self.directory / ('config.bak-univpn-' + uuid.uuid4().hex)
                    fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(fd, 'wb') as f:
                        f.write(original)
                        f.flush()
                        os.fsync(f.fileno())
                if self._read()[2] != revision:
                    raise AppError('SSH 配置已变化，请重新预览后保存', 409)
                os.replace(temporary, self.path)
                return {'ok': True, 'changed': True, 'command': plan['command'],
                        'backup': str(backup) if backup else None}
            finally:
                if temporary:
                    temporary.unlink(missing_ok=True)
