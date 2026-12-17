# Third-Party Notices

## proxy-bridge

`proxy-bridge` itself is licensed under the **MIT License**. See [`LICENSE`](LICENSE).

## Bundled Components

### Mihomo (`proxy-bridge-mihomo` / `proxy-bridge-mihomo.exe`)

- **Project**: Mihomo
- **Pinned Version**: `v1.19.35`
- **Upstream Repository**: https://github.com/MetaCubeX/mihomo
- **Source Tag / Release**: https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35
- **License**: GNU General Public License v3.0 (GPL-3.0)

`proxy-bridge` spawns `proxy-bridge-mihomo` as a separate child process (see `docs/adr/0001-mihomo-child-process.md`).
Release archives bundle the unmodified, checksum-verified Mihomo `v1.19.35` executable renamed to `proxy-bridge-mihomo` (`proxy-bridge-mihomo.exe` on Windows) alongside the full GPL-3.0 license text in [`LICENSE-MIHOMO`](LICENSE-MIHOMO).

Corresponding source code for Mihomo `v1.19.35` is available from the upstream repository at https://github.com/MetaCubeX/mihomo/tree/v1.19.35.
