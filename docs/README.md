# Documentation index

Start with the [README](../README.md) (build and CLI) and
[CONFIGURATION.md](../CONFIGURATION.md) (every option and limit). When a
document below disagrees with those two or with the code, they win.

## Current reference

| Document | Contents |
| --- | --- |
| [CONFIGURATION.md](../CONFIGURATION.md) | Configuration format, protocols, DNS, ad blocking, TUN, configuration encryption, COS publishing |
| [PACKAGING.md](../PACKAGING.md) | Release archives, signing, notarization, C API package |
| [desktop/README.md](../desktop/README.md) | Desktop app: features, front-end layout, processes, signing, verification |
| [desktop/UPDATES.md](../desktop/UPDATES.md) | Desktop auto-update |
| [ios/README.md](../ios/README.md) | iOS/iPadOS app and Packet Tunnel |
| [core-runtime.md](core-runtime.md) | Core lifecycle, connection tracking, limits |
| [platform-runtime.md](platform-runtime.md) | Packet processing, host ABI, platform acceptance evidence |
| [compatibility.md](compatibility.md) | Summary of the supported Clash/mihomo subset and controller API |
| [vless-protocol.md](vless-protocol.md) | VLESS, REALITY, Vision and XUDP implementation and verification |
| [hysteria2-protocol.md](hysteria2-protocol.md) | Hysteria2 status (details in CONFIGURATION.md) |
| [release.md](release.md) | Local release packaging and license notices |
| [offline-build.md](offline-build.md) | Offline source snapshots |
| [domain-filtering.md](domain-filtering.md) | Domain/IP filtering formats, community list subscriptions, HTTPDNS rules |
| [blackmatrix7-surge.md](blackmatrix7-surge.md) | Using blackmatrix7 Surge ad-blocking lists and modules |

## Manual acceptance

| Document | Contents |
| --- | --- |
| [windows-manual-acceptance.md](windows-manual-acceptance.md) | Windows TUN and node acceptance steps and record |
| [private-proxy-test.md](private-proxy-test.md) | Testing a private configuration on Windows |

## Plans and history

These record past states. Branch names, paths, line numbers and statuses are
as of their date and are not maintained.

| Document | Contents |
| --- | --- |
| [UDP_STREAMING_FIX_PLAN.md](UDP_STREAMING_FIX_PLAN.md) | iOS UDP streaming fix plan (2026-10-31); fixes implemented, device soak test outstanding |
| [rust-progress.md](rust-progress.md) | Rust rewrite plan and progress |
| [continuation.md](continuation.md) | Rewrite task ledger |
| [handoff.md](handoff.md) | Rewrite handoff (2026-09-13) |
| [macos-migration-handoff.md](macos-migration-handoff.md) | macOS migration handoff (2026-09-23) |
