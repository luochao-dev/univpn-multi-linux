# Third-party code and provenance

This Linux application is licensed GPL-3.0-only. It is an independent adaptation,
not an official UniVPN / Leagsoft product and not an upstream release.

## UniVPN Multi Plus (MIT)

- Source: https://github.com/SIPSK/univpn-multi-plus
- Reviewed commit: `2397cfe609173992d41d9258e1dea406d8173906`
- Copyright: 2026 SIPSK; full MIT notice in `licenses/univpn-multi-plus-MIT.txt`.
- `web/style.css` is adapted from its stylesheet; `server.py` adapts the
  localhost Host/Origin/token/cookie authorization pattern. Linux lifecycle,
  profile model, UI JavaScript, and namespace implementation are newly written.
- No Windows vendor patch offsets are applied to Linux executables.

## UniVPN Docker Gateway (GPL-3.0-only)

- Source: https://github.com/JavaZeroo/univpn-docker-gateway
- Reviewed commit: `8354127e4278e50241b581abadce9de6c5b31911`
- Selected upstream modules are included in `univpn_multi_linux/vendor/gateway/`:
  native engine/RPC/messages/authentication, challenge state machine, certificate
  policy, profile writer, SOCKS proxy, and hash-verified vendor runtime preparation.
- The original GPLv3 text is at `LICENSE`.
- `NamespaceEngine` overrides the Docker-specific isolation check with actual
  Linux namespace identity checks. The native protocol and binary hash guards
  remain unchanged. Worker lifetime cleanup is provided by bubblewrap PID isolation.
- `socks_proxy.py` adds optional, independent established-flow readiness and
  sanitized connection-event callbacks. Linux workers use session/interface
  validity for existing VPN-bound flows while retaining probe checks for new
  connections. The upstream readiness behavior remains the default for callers.
- Selected upstream tests are retained with module import paths adjusted in
  `tests/test_vendor_*.py`; see the same GPL license.

## Proprietary vendor runtime

The official UniVPN engine is not covered by this project's license. Its local
cache and runtime in `.runtime/` are excluded from source distributions. Preparation
downloads release `10781.21.0.0831` from Leagsoft, verifies archive and per-file
SHA256/size against the pinned upstream manifest, and extracts only the allowlist.
It does not run the vendor installer or change the existing host installation.

## User-local networking dependencies

`tools/bootstrap.sh` can download the distribution's slirp4netns/libslirp packages
using APT and unpack them into `.deps/`. These binaries retain their own licenses
and distribution notices and are excluded from source distributions.
