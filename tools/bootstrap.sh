#!/bin/bash
# User-local dependency preparation for Debian/Ubuntu amd64. No sudo, installer, or host routing edits.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
if [[ $(uname -m) != x86_64 ]]; then
  echo '当前只支持 Linux x86_64。' >&2; exit 1
fi
for dependency in bwrap ip /usr/bin/python3; do
  if ! command -v "$dependency" >/dev/null; then
    echo "缺少系统依赖：$dependency（Debian/Ubuntu 软件包：bubblewrap、iproute2、python3）。" >&2
    exit 1
  fi
done
if ! command -v slirp4netns >/dev/null && [[ ! -x .deps/root/usr/bin/slirp4netns ]]; then
  mkdir -p .deps/packages .deps/root
  (cd .deps/packages && apt-get download slirp4netns libslirp0)
  for package in .deps/packages/*.deb; do dpkg-deb -x "$package" .deps/root; done
fi
/usr/bin/python3 -m univpn_multi_linux prepare
/usr/bin/python3 -m univpn_multi_linux doctor
echo '准备完成。启动：./start.sh --open；无账号双实例检查：/usr/bin/python3 -m univpn_multi_linux self-test'
