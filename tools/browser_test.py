"""Local browser acceptance with fake VPN engines; never logs in to a gateway."""
from pathlib import Path
import sys
import tempfile
import threading
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))
from playwright.sync_api import expect, sync_playwright
from test_linux import FakeInstance
from univpn_multi_linux.manager import Manager
from univpn_multi_linux.server import Server
from univpn_multi_linux.ssh_config import SSHConfig


def main():
    with tempfile.TemporaryDirectory() as directory:
        manager = Manager(Path(directory), Path(directory), factory=FakeInstance)
        manager.ssh_config = SSHConfig(Path(directory))  # Never touch the real user's SSH config.
        server = Server(manager)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        errors = []
        try:
            with patch('univpn_multi_linux.manager.inspect_gateway_certificate', return_value='ab' * 32) as inspector, sync_playwright() as p:
                browser = p.chromium.launch(executable_path='/usr/bin/google-chrome', headless=True)
                page = browser.new_page(viewport={'width': 1200, 'height': 950})
                page.on('pageerror', lambda exc: errors.append(str(exc)))
                page.goto(server.origin + '/#' + server.token)
                page.get_by_role('heading', name='添加第一条连接').wait_for()
                for name, port in [('示例开发环境 A', '1081'), ('示例测试环境 B', '1082')]:
                    page.get_by_role('button', name='＋ 添加连接').click()
                    dialog = page.locator('#dialog')
                    for field, value in {'name':name, 'gateway':'vpn.example.com', 'cidrs':'192.0.2.10/32',
                                         'probe_host':'192.0.2.10', 'proxy_port':port}.items():
                        dialog.locator(f'[name="{field}"]').fill(value)
                    dialog.get_by_role('button', name='保存连接').click()
                    page.locator('.vpn-name', has_text=name).wait_for()
                rows = page.locator('.vpn-row')
                rows.nth(0).get_by_role('button', name='添加到 SSH 配置', exact=True).click()
                ssh = page.locator('#ssh-dialog')
                expect(ssh.locator('#ssh-save')).to_be_enabled()
                assert not manager.ssh_config.path.exists()
                ssh.locator('#ssh-username').fill('developer')
                expect(ssh.locator('#ssh-save')).to_be_disabled()
                ssh.get_by_role('button', name='预览配置', exact=True).click()
                expect(ssh.locator('#ssh-preview')).to_contain_text('User developer')
                ssh.get_by_role('button', name='保存到 SSH 配置', exact=True).click()
                expect(ssh.locator('#ssh-result')).to_contain_text('已保存')
                original_ssh = manager.ssh_config.path.read_bytes()
                ssh.get_by_role('button', name='预览配置', exact=True).click()
                expect(ssh.locator('#ssh-result')).to_contain_text('已有相同配置')
                expect(ssh.locator('#ssh-save')).to_be_disabled()
                ssh.locator('#ssh-username').fill('build-user')
                ssh.get_by_role('button', name='预览配置', exact=True).click()
                expect(ssh.locator('#ssh-preview')).to_contain_text('User build-user')
                ssh.get_by_role('button', name='保存到 SSH 配置', exact=True).click()
                expect(ssh.locator('#ssh-result')).to_contain_text('原配置备份')
                backup = next(manager.ssh_config.directory.glob('config.bak-*'))
                assert backup.read_bytes() == original_ssh
                page.set_viewport_size({'width':390, 'height':844})
                assert ssh.evaluate('(el) => el.scrollWidth <= el.clientWidth')
                (ROOT / 'test-results').mkdir(exist_ok=True)
                page.screenshot(path=str(ROOT / 'test-results/ui-ssh-config.png'), full_page=True)
                ssh.get_by_role('button', name='关闭 SSH 配置窗口').click()
                rows.nth(1).get_by_role('button', name='添加到 SSH 配置', exact=True).click()
                expect(ssh.locator('#ssh-error')).to_contain_text('另一条 VPN')
                ssh.get_by_role('button', name='关闭 SSH 配置窗口').click()
                page.set_viewport_size({'width':1200, 'height':950})
                # Inspection and cancellation must not save a trust exception.
                first_id = manager.profiles[0]['id']
                rows.nth(0).get_by_role('button', name='查看证书', exact=True).click()
                certificate = page.locator('#certificate-dialog')
                certificate.get_by_text('ab' * 32, exact=True).wait_for()
                assert certificate.get_by_role('button', name='接受并保存').is_disabled()
                assert not certificate.locator('#certificate-consent').is_checked()
                assert 'approved_certificate_sha256' not in manager._profile(first_id)
                certificate.get_by_role('button', name='关闭证书窗口').click()
                assert 'approved_certificate_sha256' not in manager._profile(first_id)
                rows.nth(0).get_by_role('button', name='查看证书', exact=True).click()
                certificate.get_by_text('ab' * 32, exact=True).wait_for()
                certificate.locator('#certificate-consent').check()
                certificate.get_by_role('button', name='接受并保存').click()
                rows.nth(0).get_by_text('证书：已保存此连接的指纹例外', exact=True).wait_for()
                assert manager._profile(first_id)['approved_certificate_sha256'] == 'ab' * 32
                assert 'approved_certificate_sha256' not in manager.profiles[1]
                assert not manager.entries  # Approval never submits credentials.
                page.reload()
                rows.nth(0).get_by_role('button', name='证书设置', exact=True).wait_for()
                inspector.return_value = 'cd' * 32
                rows.nth(0).get_by_role('button', name='证书设置', exact=True).click()
                certificate.get_by_text('注意：证书已变化。', exact=False).wait_for()
                assert not certificate.locator('#certificate-consent').is_checked()
                assert certificate.get_by_role('button', name='接受并保存').is_disabled()
                assert manager._profile(first_id)['approved_certificate_sha256'] == 'ab' * 32
                page.set_viewport_size({'width':390, 'height':844})
                assert certificate.evaluate('(el) => el.scrollWidth <= el.clientWidth')
                (ROOT / 'test-results').mkdir(exist_ok=True)
                page.screenshot(path=str(ROOT / 'test-results/ui-certificate-review.png'), full_page=True)
                certificate.get_by_role('button', name='撤销证书例外').click()
                rows.nth(0).get_by_role('button', name='查看证书', exact=True).wait_for()
                assert 'approved_certificate_sha256' not in manager._profile(first_id)
                page.set_viewport_size({'width':1200, 'height':950})
                for index in range(2):
                    row = rows.nth(index)
                    assert row.locator('[name=remember_credentials]').is_checked()
                    row.locator('[name=username]').fill('simulated-user')
                    row.locator('[name=password]').fill('simulated-password')
                    row.get_by_role('button', name='连接', exact=True).click()
                    row.locator('[name=code]').wait_for(state='visible')
                    row.locator('[name=code]').fill('123456')
                    row.get_by_role('button', name='提交验证码').click()
                    row.get_by_text('可访问内网', exact=True).wait_for()
                (ROOT / 'test-results').mkdir(exist_ok=True)
                page.screenshot(path=str(ROOT / 'test-results/ui-mock-two-accounts.png'), full_page=True)
                page.reload()
                rows.nth(0).get_by_text('可访问内网', exact=True).wait_for()
                rows.nth(0).get_by_role('button', name='停止', exact=True).click()
                rows.nth(0).get_by_text('未连接', exact=True).wait_for()
                # Saved credentials survive page reload without returning the password.
                page.reload()
                first = rows.nth(0)
                first.locator('[name=username]').wait_for(state='visible')
                assert first.locator('[name=username]').input_value() == 'simulated-user'
                assert first.locator('[name=password]').input_value() == ''
                assert not first.locator('[name=password]').evaluate('(el) => el.required')
                page.screenshot(path=str(ROOT / 'test-results/ui-saved-credentials.png'), full_page=True)
                first.get_by_role('button', name='连接', exact=True).click()
                first.locator('[name=code]').wait_for(state='visible')
                assert manager.entries[first_id]['instance'].calls[0][1]['password'] == 'simulated-password'
                first.locator('[name=code]').fill('123456')
                first.get_by_role('button', name='提交验证码').click()
                first.get_by_text('可访问内网', exact=True).wait_for()
                # A dead engine exposes manual reconnect, with no automatic SMS retry.
                with manager.lock:
                    manager.entries[first_id]['instance'].closed = True
                first.get_by_role('button', name='重新连接', exact=True).wait_for()
                first.get_by_role('button', name='重新连接', exact=True).click()
                first.locator('[name=code]').wait_for(state='visible')
                first.locator('[name=code]').fill('123456')
                first.get_by_role('button', name='提交验证码').click()
                first.get_by_text('可访问内网', exact=True).wait_for()
                first.get_by_role('button', name='忘记账号密码', exact=True).click()
                first.get_by_role('button', name='忘记账号密码', exact=True).wait_for(state='hidden')
                assert first.get_by_text('可访问内网', exact=True).is_visible()
                first.get_by_role('button', name='停止', exact=True).click()
                first.get_by_text('未连接', exact=True).wait_for()
                page.reload()
                first.locator('[name=username]').wait_for(state='visible')
                assert first.locator('[name=username]').input_value() == ''
                assert first.locator('[name=password]').evaluate('(el) => el.required')
                assert not first.locator('[name=remember_credentials]').is_checked()
                assert rows.nth(1).get_by_text('可访问内网', exact=True).is_visible()
                page.on('dialog', lambda d: d.accept())
                rows.nth(0).get_by_role('button', name='删除', exact=True).click()
                expect(rows).to_have_count(1)
                # A certificate failure must remain readable after stop and reload.
                with manager.lock:
                    entry = next(iter(manager.entries.values()))
                    entry['instance'].status = {'state':'failed', 'error':'certificate_verification_failed',
                                               'certificate_diagnostic':{'reason':'untrusted_chain', 'verify_code':19}}
                rows.nth(0).get_by_text('TLS 校验码 19', exact=False).wait_for()
                rows.nth(0).get_by_role('button', name='查看证书', exact=True).click()
                certificate.get_by_text('cd' * 32, exact=True).wait_for()
                assert not manager.entries
                certificate.get_by_role('button', name='关闭证书窗口').click()
                rows.nth(0).get_by_text('未连接', exact=True).wait_for()
                page.reload()
                rows.nth(0).get_by_text('上次失败：', exact=False).wait_for()
                assert '尚未提交账号密码' in rows.nth(0).locator('.row-error').inner_text()
                rows.nth(0).get_by_role('button', name='删除', exact=True).click()
                page.get_by_role('heading', name='添加第一条连接').wait_for()
                page.set_viewport_size({'width':390, 'height':844})
                assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
                assert not errors, errors
                browser.close()
        finally:
            server.shutdown();server.server_close();thread.join(2);manager.close()
    print('PASS: SSH 预览、写入、备份、重复及冲突处理；默认保存凭据、刷新后一键连接、断线后手动重连、在线忘记凭据；证书确认、双账号模拟短信、失败记录、独立停止、窄屏布局；无 JS 异常。')


if __name__ == '__main__':
    main()
