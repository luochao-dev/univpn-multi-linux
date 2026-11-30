"""Profile ownership and one-shot authentication; no automatic SMS retries."""
import json
import threading
import time
import uuid

from .config import AppError, atomic_json, private_dir, validate
from .credentials import CredentialStore
from .diagnostics import clean_failure, inspect_gateway_certificate
from .namespace import Instance, doctor
from .ssh_config import SSHConfig


class Manager:
    def __init__(self, runtime, vendor, factory=Instance):
        self.runtime = private_dir(runtime)
        self.vendor = vendor.resolve()
        self.path = self.runtime / 'profiles.json'
        self.failure_path = self.runtime / 'last-failures.json'
        self.failures = {}
        self.factory = factory
        self.lock = threading.RLock()
        self.entries = {}
        self.certificate_reviews = {}
        self.closing = False
        self.ssh_config = SSHConfig()
        self.profiles = []
        if self.path.exists():
            data = json.loads(self.path.read_text())
            if not isinstance(data, list) or len(data) > 32:
                raise AppError('配置文件无效')
            ids, ports = set(), set()
            for item in data:
                identity = str(uuid.UUID(item['id']))
                profile = {**validate(item), 'id': identity}
                if identity in ids or profile['proxy_port'] in ports:
                    raise AppError('配置中的 ID 或端口重复')
                ids.add(identity)
                ports.add(profile['proxy_port'])
                self.profiles.append(profile)
        self.credentials = CredentialStore(self.runtime / 'credentials.json', self.profiles)
        if self.failure_path.exists():
            data = json.loads(self.failure_path.read_text())
            if isinstance(data, dict):
                for profile in self.profiles:
                    failure = clean_failure(data.get(profile['id']))
                    if failure:
                        self.failures[profile['id']] = failure

    def _remember_failure(self, identity, status):
        failure = clean_failure(status)
        if failure and self.failures.get(identity) != failure:
            self.failures[identity] = failure
            atomic_json(self.failure_path, self.failures)

    def _forget_failure(self, identity):
        if self.failures.pop(identity, None) is not None:
            atomic_json(self.failure_path, self.failures)

    def _profile(self, identity):
        for profile in self.profiles:
            if profile['id'] == identity:
                return profile
        raise AppError('找不到该连接', 404)

    def _certificate_profile(self, identity):
        profile = self._profile(identity)
        if identity in self.entries or self.closing:
            raise AppError('请先停止该实例，再修改证书信任', 409)
        return profile

    def inspect_certificate(self, identity):
        with self.lock:
            profile = dict(self._certificate_profile(identity))
            review_id = uuid.uuid4().hex
            self.certificate_reviews[identity] = {'review_id': review_id}
        try:
            digest = inspect_gateway_certificate(profile['gateway'], profile['port'])
        except (OSError, ValueError):
            with self.lock:
                if self.certificate_reviews.get(identity, {}).get('review_id') == review_id:
                    self.certificate_reviews.pop(identity, None)
            raise AppError('无法读取网关证书，请检查地址、网络后重试；没有更改信任设置', 502) from None
        with self.lock:
            current = self._certificate_profile(identity)
            if (self.certificate_reviews.get(identity, {}).get('review_id') != review_id
                    or (current['gateway'], current['port']) != (profile['gateway'], profile['port'])):
                raise AppError('连接状态已变化，请重新查看证书', 409)
            review = {'review_id': review_id, 'gateway': profile['gateway'], 'port': profile['port'],
                      'sha256': digest, 'expires_at': time.monotonic() + 300}
            self.certificate_reviews[identity] = review
            return {key: value for key, value in review.items() if key != 'expires_at'} | {'expires_in': 300}

    def accept_certificate(self, identity, body):
        with self.lock:
            profile = self._certificate_profile(identity)
            review = self.certificate_reviews.get(identity)
            if body.get('accept_untrusted_certificate') is not True:
                raise AppError('需要明确确认接受此网关的证书例外')
            if (not review or review.get('expires_at', 0) <= time.monotonic()
                    or body.get('review_id') != review['review_id']
                    or body.get('sha256') != review.get('sha256')
                    or (profile['gateway'], profile['port']) != (review.get('gateway'), review.get('port'))):
                raise AppError('证书确认已过期或不匹配，请重新查看证书', 409)
            replacement = {**validate({**profile, 'approved_certificate_sha256': review['sha256']}),
                           'id': identity}
            updated = [replacement if p['id'] == identity else p for p in self.profiles]
            atomic_json(self.path, updated)
            self.profiles = updated
            self.certificate_reviews.pop(identity, None)
            self._forget_failure(identity)
        return {'ok': True}

    def clear_certificate(self, identity):
        with self.lock:
            profile = self._certificate_profile(identity)
            replacement = {k: v for k, v in profile.items() if k != 'approved_certificate_sha256'}
            updated = [replacement if p['id'] == identity else p for p in self.profiles]
            atomic_json(self.path, updated)
            self.profiles = updated
            self.certificate_reviews.pop(identity, None)
        return {'ok': True}

    def add(self, body):
        profile = validate(body)
        with self.lock:
            if self.closing or len(self.profiles) >= 32:
                raise AppError('无法再添加连接', 409)
            if any(p['proxy_port'] == profile['proxy_port'] for p in self.profiles):
                raise AppError('每条连接需要不同的代理端口', 409)
            profile['id'] = str(uuid.uuid4())
            updated = self.profiles + [profile]
            atomic_json(self.path, updated)
            self.profiles = updated
            return profile

    def remove(self, identity):
        with self.lock:
            self._profile(identity)
            if identity in self.entries:
                raise AppError('请先停止该实例', 409)
            self.credentials.remove(identity)
            updated = [p for p in self.profiles if p['id'] != identity]
            atomic_json(self.path, updated)
            self.profiles = updated
            self._forget_failure(identity)
            self.certificate_reviews.pop(identity, None)
        return {'ok': True}

    def forget_credentials(self, identity):
        with self.lock:
            profile = self._profile(identity)
            self.credentials.forget(profile)
        return {'ok': True}

    def configure_ssh(self, identity, body, save=False):
        with self.lock:
            profile = dict(self._profile(identity))
        if save:
            return self.ssh_config.install(profile, body.get('username'), body.get('revision'))
        return self.ssh_config.preview(profile, body.get('username'))

    def connect(self, identity, body):
        with self.lock:
            profile = self._profile(identity)
            if identity in self.entries or self.closing:
                raise AppError('实例已存在，请先停止再重新登录', 409)
            username, password, remember = self.credentials.resolve(profile, body)
            self.credentials.save(profile, username, password, remember)
            self._forget_failure(identity)
            self.certificate_reviews.pop(identity, None)
            instance = self.factory(dict(profile), self.runtime, self.vendor)
            entry = {'instance': instance, 'busy': True, 'status': {'state': 'starting'}, 'error': None}
            self.entries[identity] = entry

            def operation():
                try:
                    instance.start()
                    with self.lock:
                        if self.closing:
                            return
                        entry['status'] = {'state': 'password_submitted'}
                    response = instance.call('login', username=username, password=password)
                    with self.lock:
                        entry['status'] = response
                        self._remember_failure(identity, response)
                except Exception:
                    with self.lock:
                        entry['error'] = '启动或认证未完成；停止实例后检查环境、证书与登录信息'
                        self._remember_failure(identity, {'error': 'operation_failed'})
                finally:
                    with self.lock:
                        entry['busy'] = False
                        closing = self.closing
                    if closing:
                        instance.close()

            thread = threading.Thread(target=operation, daemon=True)
            entry['thread'] = thread
            thread.start()
        return {'ok': True, 'pending': True}

    def sms(self, identity, body):
        code = body.get('code', '')
        if not isinstance(code, str) or not code.isascii() or not code.isdigit() or not 4 <= len(code) <= 10:
            raise AppError('请输入 4–10 位短信验证码')
        with self.lock:
            entry = self.entries.get(identity)
            if not entry or entry['busy'] or self.closing:
                raise AppError('没有可提交验证码的会话', 409)
            status = entry['instance'].call('status')
            if (status.get('state') != 'awaiting_sms'
                    or body.get('attempt_id') != status.get('attempt_id')
                    or body.get('challenge_id') != status.get('challenge_id')):
                raise AppError('验证码会话已变化或过期，请刷新状态', 409)
            entry['busy'] = True

            def operation():
                try:
                    result = entry['instance'].call('sms', attempt_id=status['attempt_id'],
                                                   challenge_id=status['challenge_id'], code=code)
                    with self.lock:
                        entry['status'] = result
                        self._remember_failure(identity, result)
                except Exception:
                    with self.lock:
                        entry['error'] = '验证码提交结果未确认，请检查状态；不会自动重发'
                        self._remember_failure(identity, {'error': 'operation_failed'})
                finally:
                    with self.lock:
                        entry['busy'] = False

            entry['thread'] = threading.Thread(target=operation, daemon=True)
            entry['thread'].start()
        return {'ok': True, 'pending': True}

    def disconnect(self, identity):
        with self.lock:
            self._profile(identity)
            entry = self.entries.get(identity)
            if not entry:
                return {'ok': True}
            if entry['busy']:
                raise AppError('当前认证操作尚未结束，请等待状态返回后停止', 409)
            try:
                entry['status'] = entry['instance'].call('status')
            except Exception:
                pass
            self._remember_failure(identity, entry['status'])
            entry['busy'] = True
        entry['instance'].close()
        with self.lock:
            self.entries.pop(identity, None)
        return {'ok': True}

    def state(self):
        with self.lock:
            result = []
            for profile in self.profiles:
                value = {**profile, 'status': {'state': 'stopped'}, 'busy': False, 'error': None}
                entry = self.entries.get(profile['id'])
                if entry:
                    if not entry['busy']:
                        try:
                            entry['status'] = entry['instance'].call('status')
                        except Exception:
                            entry['status'] = {**entry['status'], 'state': 'failed', 'engine_alive': False,
                                              'error': entry['status'].get('error') or 'engine_unavailable'}
                    self._remember_failure(profile['id'], entry['status'])
                    # Only protocol controller metadata is exposed; no native log data.
                    value.update(status=entry['status'], busy=entry['busy'], error=entry['error'])
                value['last_failure'] = self.failures.get(profile['id'])
                value.update(self.credentials.metadata(profile))
                result.append(value)
            return {'profiles': result, 'closing': self.closing,
                    'capabilities': {'saved_credentials': True, 'ssh_config': True}}

    def environment(self):
        return doctor(self.vendor)

    def close(self):
        with self.lock:
            self.closing = True
            self.certificate_reviews.clear()
            entries = list(self.entries.values())
        # Let namespace startup finish before cleanup; its hard deadlines are bounded.
        for entry in entries:
            thread = entry.get('thread')
            if thread:
                thread.join(timeout=45)
            entry['instance'].close()
        with self.lock:
            self.entries.clear()
