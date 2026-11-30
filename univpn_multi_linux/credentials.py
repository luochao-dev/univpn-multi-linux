"""User-requested local credential storage, separate from connection profiles."""
import json
import os
import stat

from .config import AppError, atomic_json


def validate_credentials(username, password):
    for value, size in ((username, 384), (password, 128)):
        if not isinstance(value, str) or not value or '\0' in value or len(value.encode()) >= size:
            raise AppError('请输入有效的账号和密码；修改账号后需要重新输入密码')
    return username, password


class CredentialStore:
    """Plain local JSON, owner-only permissions; passwords never enter API state."""
    def __init__(self, path, profiles):
        self.path = path
        self.entries = {}
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return
        except OSError:
            raise AppError('无法安全读取本地凭据文件') from None
        try:
            with os.fdopen(fd, 'r') as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_size > 262144:
                    raise AppError('本地凭据文件属性无效')
                os.fchmod(stream.fileno(), 0o600)
                data = json.load(stream)
            if not isinstance(data, dict):
                raise ValueError()
            for profile in profiles:
                entry = data.get(profile['id'])
                if not isinstance(entry, dict):
                    continue
                if entry.get('remember') is False:
                    self.entries[profile['id']] = {'remember': False}
                elif (entry.get('remember') is True
                      and (entry.get('gateway'), entry.get('port')) == (profile['gateway'], profile['port'])):
                    username, password = validate_credentials(entry.get('username'), entry.get('password'))
                    self.entries[profile['id']] = self._saved(profile, username, password)
        except (ValueError, UnicodeError, OSError):
            raise AppError('本地凭据文件无效，无法加载已保存的账号密码') from None

    @staticmethod
    def _saved(profile, username, password):
        return {'remember': True, 'gateway': profile['gateway'], 'port': profile['port'],
                'username': username, 'password': password}

    def _entry(self, profile):
        entry = self.entries.get(profile['id'], {})
        if entry.get('remember') is True and (
                entry.get('gateway'), entry.get('port')) != (profile['gateway'], profile['port']):
            return {}
        return entry

    def metadata(self, profile):
        entry = self._entry(profile)
        return {'saved_username': entry.get('username', ''),
                'has_saved_credentials': bool(entry.get('password')),
                'remember_credentials': entry.get('remember', True)}

    def resolve(self, profile, body):
        entry = self._entry(profile)
        username = body.get('username', entry.get('username'))
        password = body.get('password')
        if password in (None, '') and username == entry.get('username'):
            password = entry.get('password')
        remember = body.get('remember_credentials', entry.get('remember', True))
        if type(remember) is not bool:
            raise AppError('保存账号密码选项无效')
        return (*validate_credentials(username, password), remember)

    def _write(self, updated):
        try:
            atomic_json(self.path, updated)
        except OSError:
            raise AppError('无法写入本地登录信息，请检查存储目录权限') from None
        self.entries = updated

    def save(self, profile, username, password, remember=True):
        entry = self._saved(profile, username, password) if remember else {'remember': False}
        self._write({**self.entries, profile['id']: entry})

    def forget(self, profile):
        self._write({**self.entries, profile['id']: {'remember': False}})

    def remove(self, identity):
        if identity in self.entries:
            self._write({key: value for key, value in self.entries.items() if key != identity})
