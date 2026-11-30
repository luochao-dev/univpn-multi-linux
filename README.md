# UniVPN Multi Linux

Linux x86_64 多账号管理器：本地网页、短信验证码、每账号独立 SOCKS5 代理。
基于 UniVPN Multi Plus 的管理界面思路与 Linux 官方引擎 RPC 实现，**不需要 Docker、虚拟机或 sudo**。

当前为 0.1.0 开发版。真实网关登录必须由用户手动输入凭据；模拟测试和未登录引擎自检不能证明某个网关的短信及业务访问已通过。
目前已验证一条真实 VPN 的认证、隧道和 SOCKS5 → SSH 路径；两个真实账号同时在线尚待验收。部分网关的终端认证兼容性仍在排查，详见 [验证记录](VALIDATION.md)。

## 启动

已完成依赖准备时，在项目目录运行：

```bash
./start.sh --open
```

保持启动终端运行。关闭网页不会关闭 VPN；Ctrl+C 退出后台会清理本程序创建的所有实例。
重复启动会打开同一个管理器。网页地址带本机访问令牌，请不要分享。

新机器（Ubuntu/Debian amd64）先准备系统的 `python3`、`bubblewrap`、`iproute2`、CA 证书及 `/dev/net/tun`，然后：

```bash
git clone https://github.com/luochao-dev/univpn-multi-linux.git
cd univpn-multi-linux
./tools/bootstrap.sh
/usr/bin/python3 -m univpn_multi_linux doctor
/usr/bin/python3 -m univpn_multi_linux self-test
```

bootstrap 将网络依赖解压到项目目录，将官方固定版本引擎下载到 `.runtime/vendor`，不运行厂商安装器。
系统必须允许非特权 user/network namespace；AppArmor、企业策略或沙箱可能禁用它们。doctor 会报告失败，程序不会尝试修改系统策略。

## 添加和连接账号

1. 添加名称、VPN 网关和端口。
2. 明确填写需要访问的 IPv4 网段或 `/32` 主机；不能使用默认路由，也不能与内部接入网段 `100.127.254.0/24` 重叠。
3. 填写其中一台能返回 SSH banner 的服务器及端口，用于确认真实连通性；它不会使用 SSH 账号，也不会登录服务器。
4. 为各账号分配不同的本机代理端口，例如 A 为 1081、B 为 1082。
5. 在各连接卡片输入 VPN 账号密码，点击连接；出现验证码输入框后提交本次短信。
6. 页面显示“可访问内网”才代表认证、隧道和该 SSH 探测均已通过。仅“隧道已建立”不等于业务已通。

密码/短信不写入管理器配置，不放进进程参数或环境变量，不自动重新认证或重发短信。
验证码绑定当前 attempt/challenge；失败或过期后停止实例，再由用户显式发起新登录。
当前没有密码保存、开机自动登录和托盘图标。账户信息不从已有客户端秘密配置中导入。

## 使用内网

当前提供 **IPv4 TCP SOCKS5 CONNECT**，不提供 UDP、IPv6、目标域名解析或宿主机透明路由。
允许的目标由每条连接的 CIDR 限制；不要将它当作通用互联网代理。

```bash
# HTTP：使用数字 IPv4，选择账号 A 的端口。
curl --proxy socks5h://127.0.0.1:1081 http://192.0.2.10:8080/

# SSH：Ubuntu 的 OpenBSD netcat 支持 -X 5；可先用 nc -h 检查。
ssh -o 'ProxyCommand=nc -X 5 -x 127.0.0.1:1081 %h %p' user@192.0.2.10
```

VS Code Remote SSH 可使用 `~/.ssh/config` 中的独立 Host 别名：

```sshconfig
Host vpn-a-server
    HostName 192.0.2.10
    User your_ssh_user
    ProxyCommand nc -X 5 -x 127.0.0.1:1081 %h %p

Host vpn-b-server
    HostName 192.0.2.10
    User your_ssh_user
    ProxyCommand nc -X 5 -x 127.0.0.1:1082 %h %p
```

即使两套内网的目标 IP 相同，也能按代理端口选择账号。若目标主机身份不同，请为 SSH 配置各自的 `HostKeyAlias` 并独立核实主机密钥。
上述 IP 是文档示例，请替换为自己的内网目标地址。
浏览器应使用独立 profile 配置 SOCKS5，避免影响日常浏览；只访问数字 IPv4。

## 实现与版本

```text
普通用户网页管理器
  ├─ bwrap namespace A → 官方 UniVPNCS + 同会话短信 RPC → 内网 A
  │    └─ 127.0.0.1:1081 → slirp 转发 → VPN 绑定 SOCKS5
  └─ bwrap namespace B → 官方 UniVPNCS + 同会话短信 RPC → 内网 B
       └─ 127.0.0.1:1082 → slirp 转发 → VPN 绑定 SOCKS5
```

每个实例隔离 user、PID、network、mount、IPC、UTS。`/tmp`、`/run`、`/root`、DNS 和官方程序可写副本均独立，退出 PID 命名空间会清理已脱离父进程的厂商后台。
slirp 提供用户态出网，不改宿主机 iptables、转发开关、路由或 DNS。它仍通过宿主机当前出网路径到达网关；宿主 VPN 的路由策略可能影响第二个网关的可达性。

主机现有 `10781.18.1.0512` 安装保持原样。本版使用独立的 `10781.21.0.0831`，因为短信协议编码及 SHA256 已与该构建绑定；不会放宽哈希校验来宣称通用兼容。

默认校验网关 CA 和主机名。私有证书可填写通过可信渠道核实的完整 SHA256，也可使用下述明确确认的证书例外流程。
上游实现通过独立 TLS 连接预检再设置引擎例外，并不等价于引擎连接自身的 pinning。该连接绑定边界未被消除，弹窗会说明其风险。

管理 API 只监听 `127.0.0.1`，校验 Host、Origin、随机令牌与 SameSite cookie；配置/会话目录仅当前用户可读。
厂商日志仅存在于当前实例的私有临时目录，正常停止后删除；SIGKILL 或掉电可能留下目录，不要分享 `.runtime/`。
停止或重启管理器后，网页会保留上次失败的固定错误码和 TLS 校验原因；不保留账号、密码、验证码、认证会话 ID 或原始日志。开始新一次连接或删除配置时清除该记录。

如果没有收到短信，先查看页面错误：证书预检在账号密码提交前执行，失败时不会触发短信。
`TLS 校验码 19` 表示证书链包含不受信任的自签名证书。现场获取的摘要只能识别所见证书，不能自行证明网关身份。
关闭原 UniVPN 客户端不影响本程序独立运行，前提是当前网络能够直接到达所填网关。

### 确认私有网关证书

1. 在未连接或连接失败的条目上点击「查看证书」。失败实例会先停止；查看过程只进行不含凭据的 TLS 握手。
2. 核对网关地址和当前 SHA256。有管理员提供的指纹时应一并比对。证书与此前接受的指纹不同，会明确显示变化告警。
3. 若决定接受该网关的证书例外，勾选告知项并点击「接受并保存」。关闭弹窗或仅查看不会修改信任；确认请求有效期为 5 分钟。
4. 重新输入账号密码并点击「连接」，随后在同一登录会话提交短信验证码。保存证书本身不会自动登录或重发短信。

例外只作用于当前连接配置。以后登录的 TLS 预检必须匹配已接受的 SHA256；变化时停止，不自动替换。
在停止状态下点击「证书设置 → 撤销证书例外」，可以恢复系统 CA 和主机名校验。正在登录或已连接的实例不能变更信任。

## 验证

```bash
/usr/bin/python3 -m unittest discover -s tests -v
node --check web/app.js
/usr/bin/python3 -m univpn_multi_linux self-test
```

self-test 不访问真实 VPN 网关、不输入凭据、不发送短信：启动两套真实官方引擎，检查隔离、TUN 创建和未认证代理拒绝访问，再停止 A 并确认 B 存活，最后清理两套实例。
实际认证验收需要账号 A/B 各完成短信登录，分别访问 SSH/HTTP，然后停止 B 并再次访问 A。

## 源码与许可

项目为 GPL-3.0-only；MIT 上游界面与 HTTP 边界代码保留原署名。
来源、固定提交、改动边界见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。官方程序和本机配置不属于源码包。
