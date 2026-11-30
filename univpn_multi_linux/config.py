"""Non-secret profiles and strict boundaries for the native engine."""
import ipaddress
import json
import os
from pathlib import Path
import re
import tempfile

ROOT = Path(__file__).resolve().parent.parent
PRIVATE_NETWORK = ipaddress.IPv4Network('100.127.254.0/24')


class AppError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def private_dir(path):
    path = Path(path).absolute()
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise AppError('运行目录不能是符号链接')
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.stat().st_uid != os.getuid():
        raise AppError('运行目录必须属于当前用户')
    path.chmod(0o700)
    return path


def atomic_json(path, data):
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as f:
            temporary = Path(f.name)
            json.dump(data, f, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        temporary.chmod(0o600)
        os.replace(temporary, path)
    finally:
        if temporary:
            temporary.unlink(missing_ok=True)


def port(value, label):
    if type(value) is not int or not 1 <= value <= 65535:
        raise AppError(label + '应为 1–65535 的整数')
    return value


def validate(data):
    if not isinstance(data, dict):
        raise AppError('配置格式无效')
    name = data.get('name', '')
    gateway = data.get('gateway', '')
    if not isinstance(name, str) or not name.strip() or len(name) > 80 or any(ord(c) < 32 for c in name):
        raise AppError('请输入有效的连接名称（最多 80 字）')
    # CSDK uses a 128-byte fixed gateway field, including its terminating NUL.
    if not isinstance(gateway, str) or len(gateway) > 127 or not re.fullmatch(
            r'(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*'
            r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', gateway):
        raise AppError('网关应为 IPv4 或域名（最多 127 字节）')
    try:
        address = ipaddress.IPv4Address(gateway)
    except ValueError:
        if re.fullmatch(r'[0-9.]+', gateway):
            raise AppError('网关 IPv4 无效') from None
    else:
        if address.is_loopback or address.is_unspecified or address.is_multicast or address in PRIVATE_NETWORK:
            raise AppError('网关地址不可用于此连接')
    allowed = data.get('allowed_cidrs')
    if not isinstance(allowed, list) or not 1 <= len(allowed) <= 64:
        raise AppError('请明确填写要访问的 IPv4 网段或 /32 主机')
    try:
        networks = [ipaddress.IPv4Network(n, strict=True) for n in allowed]
        for n in networks:
            if n.prefixlen == 0 or n.overlaps(PRIVATE_NETWORK) or n.overlaps(ipaddress.IPv4Network('127.0.0.0/8')) or n.overlaps(ipaddress.IPv4Network('224.0.0.0/4')):
                raise ValueError()
        target = data['probe']
        host = ipaddress.IPv4Address(target['host'])
        if host.is_unspecified or not any(host in n for n in networks):
            raise ValueError()
    except (ValueError, TypeError, KeyError, AttributeError):
        raise AppError('网段无效或探测主机不在指定网段内；请避开 100.127.254.0/24') from None
    proxy_port = port(data.get('proxy_port'), '代理端口')
    if proxy_port < 1024:
        raise AppError('无 root 模式下代理端口应不小于 1024')
    result = dict(name=name.strip(), gateway=gateway, port=port(data.get('port', 443), '网关端口'),
                  proxy_port=proxy_port, allowed_cidrs=[str(n) for n in networks],
                  probe={'host': str(host), 'port': port(target.get('port', 22), 'SSH 探测端口'),
                         'banner_prefix': 'SSH-2.0-'})
    pin = data.get('approved_certificate_sha256', '')
    if pin:
        if not isinstance(pin, str) or not re.fullmatch('[0-9a-fA-F]{64}', pin):
            raise AppError('证书 SHA256 应为 64 位十六进制')
        result['approved_certificate_sha256'] = pin.lower()
    # Never copy unrecognized input fields: credentials cannot enter profiles.json.
    return result


def engine_config(profile):
    return {**profile, 'edition': 'lite', 'vpn_interface': 'cnem_vnic',
            'tunnel_mode': 2, 'gm_algorithm': 0, 'route_cover': 1}
