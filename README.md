<h1 align="center">
  <img src="./src-tauri/icons/icon.png" alt="Claude Clash" width="112" />
  <br>
  Claude Clash
</h1>

<h3 align="center">
  macOS-native AI Residential Egress Isolation &amp; PF Kill Switch Client<br>
  Built on <a href="https://github.com/clash-verge-rev/clash-verge-rev">Clash Verge Rev</a> &amp; <a href="https://github.com/MetaCubeX/mihomo">mihomo</a>
</h3>

<p align="center">
  <a href="./README.md">English</a> ·
  <a href="./docs/README_zh.md">简体中文</a>
</p>

> **Disclaimer**: Unofficial open-source networking tool. Not affiliated with, endorsed by, or sponsored by Anthropic, OpenAI, or Google. This repository **does not** include, sell, or recommend any proxy or residential IP provider.

---

## Why Claude Clash?

Standard proxy clients are built to *get connected*, not to *guarantee zero egress leaks* when switching nodes, waking macOS from sleep, or running CLI/desktop AI tools (Claude Code, Claude Desktop, Cursor, ChatGPT, Codex, Gemini, etc.).

**Claude Clash** adds a dedicated **AI Residential Guard** layer on top of Clash Verge Rev with macOS system-level enforcement:

| Capability | Standard Clash Client | Claude Clash |
| :--- | :---: | :---: |
| **OS-level PF Firewall Kill Switch** (`/sbin/pfctl` anchor) | No | **Yes** — hard-blocks traffic on disconnect or one-click emergency block |
| **macOS Sleep/Wake Leak Protection** (`NSWorkspace` observer) | No | **Yes** — guards reconnect transitions after lid close / wake |
| **Dual Residential Exit Profiles** | Manual YAML | **Yes** — save and switch two isolated residential exit profiles |
| **Auto-Takeover &amp; Egress Verification** | No | **Yes** — verifies live exit IP/evidence before clearing traffic |
| **Strict DNS &amp; TUN TLS Rule Isolation** | Partial | **Yes** — patched mihomo core (`tun-tls.patch`) + isolated DNS policy |
| **Isolated Background Service Namespace** | Shares default | **Yes** — runs alongside existing Clash Verge without service conflict |

---

## Key Features

- **Dedicated Residential Guard UI**: Manage residential exit profiles, one-click Kill Switch block, protection status, and domain/DNS routing in one view (`住宅代理 / Residential Guard`).
- **Kernel-Level PF Kill Switch**: Writes dedicated macOS Packet Filter (`pfctl`) anchor rules so protected AI traffic cannot silently fall back to your real IP or a dirty datacenter node.
- **Patched mihomo Core**: Includes minimal, auditable Go patches in [`tools/macos-release/mihomo/`](./tools/macos-release/mihomo/) for Darwin process matching and TUN TLS hostname recovery.
- **Process &amp; Service Isolation**: Uses its own isolated service slug (`clash-verge-service-guard`) and lockfile so it will never hijack or corrupt another Clash installation.
- **No Telemetry / No Cloud Backend**: 100% local configuration, local logs, and transparent GitHub Actions builds.

---

## Install (macOS Apple Silicon)

### Option 1: Download Unsigned DMG from GitHub Releases

Builds are produced transparently by GitHub Actions (`.github/workflows/release-macos.yml`) without Apple Developer notarization.

1. Download the latest `Claude-Clash-*-macos-arm64-unsigned.dmg` from [Releases](https://github.com/howold-lab/claude-clash/releases).
2. Open the DMG and drag **Claude Clash.app** to `/Applications`.
3. Remove the macOS quarantine attribute once in Terminal to trust your local copy:
   ```bash
   xattr -cr "/Applications/Claude Clash.app"
   ```
4. Launch **Claude Clash** from Applications.

> When enabling TUN mode or PF Kill Switch, macOS will ask for administrator permission to install the isolated local background service (`local.ai-residential.clash-verge.service`).

### Option 2: Build Locally from Source

Prerequisites on macOS (Apple Silicon):
- **Node.js 22+** and **pnpm**
- **Rust** toolchain (`rustup`, stable)
- **Go 1.23.4** (for building the patched `mihomo` sidecar)
- **Xcode Command Line Tools** (`xcode-select --install`)

```bash
# 1. Install frontend dependencies
pnpm install

# 2. Build the patched mihomo core (TUN TLS + Darwin process matching)
mkdir -p src-tauri/sidecar
bash tools/macos-release/mihomo/build.sh /tmp/claude-clash-mihomo
cp /tmp/claude-clash-mihomo/bin/verge-mihomo src-tauri/sidecar/verge-mihomo-aarch64-apple-darwin
cp /tmp/claude-clash-mihomo/bin/verge-mihomo src-tauri/sidecar/verge-mihomo-alpha-aarch64-apple-darwin

# 3. Build the isolated macOS guard service binaries
cargo build --manifest-path vendor/clash-verge-service-ipc/Cargo.toml \
  --release --features standalone,client,guard-channel \
  --bin clash-verge-service --bin clash-verge-service-install --bin clash-verge-service-uninstall

# 4. Build the Tauri application bundle (unsigned / ad-hoc)
pnpm exec tauri build --target aarch64-apple-darwin --bundles app
```

The resulting app bundle will be at:
`target/aarch64-apple-darwin/release/bundle/macos/Claude Clash.app`

---

## Platform Support

- **macOS (Apple Silicon / arm64)**: Primary supported target (PF Kill Switch, `NSWorkspace` sleep/wake guard, `libproc` process probe, isolated LaunchDaemon service).
- **Windows / Linux**: Upstream Clash Verge Rev code remains in the tree, but the AI Residential PF Kill Switch and macOS native probes are **macOS-only**.

---

## FAQ

- **Why is the DMG unsigned?**
  This is a community open-source build without a paid Apple Developer ID certificate. Every DMG in Releases is built directly from public source via GitHub Actions so you can audit the workflow and source code, or build locally yourself.
- **Does it include any residential IP or proxy subscription?**
  No. Bring your own residential SOCKS5/HTTP exit and ordinary relay subscription.
- **Will it overwrite my existing Clash Verge Rev installation?**
  No. It uses an isolated bundle identifier (`local.ai-residential.clash-verge`) and isolated service namespace (`clash-verge-service-guard`).

---

## Acknowledgement &amp; License

Claude Clash is built upon and deeply grateful to:

- [clash-verge-rev/clash-verge-rev](https://github.com/clash-verge-rev/clash-verge-rev) (GPL-3.0)
- [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) (GPL-3.0)
- [tauri-apps/tauri](https://github.com/tauri-apps/tauri)

Licensed under the **GNU General Public License v3.0 (GPL-3.0)**. See [`LICENSE`](./LICENSE) for details.
