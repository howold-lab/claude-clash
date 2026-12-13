<h1 align="center">
  <img src="../src-tauri/icons/icon.png" alt="Claude Clash" width="112" />
  <br>
  Claude Clash
</h1>

<h3 align="center">
  macOS 原生 AI 住宅出口隔离 &amp; PF 防火墙硬阻断客户端<br>
  基于 <a href="https://github.com/clash-verge-rev/clash-verge-rev">Clash Verge Rev</a> 与 <a href="https://github.com/MetaCubeX/mihomo">mihomo</a> 构建
</h3>

<p align="center">
  <a href="../README.md">English</a> ·
  <a href="./README_zh.md">简体中文</a>
</p>

> **声明**：本项目为非官方开源网络隔离工具，与 Anthropic、OpenAI、Google 无任何关联。本项目**不提供、不内置、也不推荐**任何代理节点或住宅 IP 服务商。

---

## 为什么做 Claude Clash？

普通代理客户端的目标只是“连得上”，但当你重度使用 **Claude Code / Claude Desktop / Cursor / ChatGPT / Codex / Gemini** 等 AI 工具时，最致命的问题往往发生在边界瞬间：节点断开回退直连、合盖休眠再唤醒、DNS 泄漏、或 TUN 流量未正确匹配域名。

**Claude Clash** 在 Clash Verge Rev 之上构建了一套 macOS 原生系统级 **AI 住宅出口保护层**：

| 能力对比 | 普通 Clash 客户端 | Claude Clash |
| :--- | :---: | :---: |
| **系统级 PF 防火墙 Kill Switch**（`/sbin/pfctl` anchor） | 无 | **支持** — 断线或一键「立即阻断」直接内核级硬拦截 |
| **macOS 休眠/唤醒防漏**（`NSWorkspace` 监听） | 无 | **支持** — 保护合盖/唤醒重连窗口期不漏真实 IP |
| **双住宅出口配置切换** | 手写 YAML | **支持** — 保存两套住宅出口配置快速切换 |
| **自动接管与出口验真**（Evidence / Verification） | 无 | **支持** — 验证实际出口与证据链，异常自动拦截 |
| **严格 DNS 与 TUN TLS 隔离** | 部分 | **支持** — 内置 mihomo TUN TLS 补丁 + 独立 DNS 分流策略 |
| **独立系统服务命名空间** | 与原版冲突 | **支持** — 独立服务标识，可与原版 Clash Verge 共存不冲突 |

---

## 核心特性

- **专属住宅代理与保护面板**：集中管理住宅出口配置、一键 PF 硬阻断、保护状态和网站分流/DNS 规则。
- **PF 内核级 Kill Switch**：通过 `/sbin/pfctl` 写入独立 anchor 规则，防止受保护的 AI 流量在异常时悄悄回落到本机真实 IP 或普通机房节点。
- **可审计的 mihomo 补丁**：[`tools/macos-release/mihomo/`](../tools/macos-release/mihomo/) 包含极简透明的 Go 补丁，用于增强 macOS 进程识别与 TUN TLS 主机名恢复。
- **服务与锁文件彻底隔离**：使用独立服务名 `clash-verge-service-guard`，不会劫持或覆盖你原有的 Clash 客户端。
- **纯本地运行**：无后端服务器、无遥测上报、无强制自动更新服，所有配置和日志仅保存在本地。

---

## 安装与使用（macOS Apple Silicon）

### 方式一：下载 GitHub Actions 构建的未签名 DMG

本仓库通过 `.github/workflows/release-macos.yml` 公开透明构建 macOS（arm64）安装包，不带苹果开发者公证签名。

1. 前往 [Releases](https://github.com/howold-lab/claude-clash/releases) 下载 `Claude-Clash-*-macos-arm64-unsigned.dmg`。
2. 打开 DMG，将 **Claude Clash.app** 拖入 `/Applications`。
3. 在终端执行一次本地信任命令（解除 macOS 隔离属性）：
   ```bash
   xattr -cr "/Applications/Claude Clash.app"
   ```
4. 从「应用程序」打开 **Claude Clash**。

> 首次开启 TUN 模式或 PF Kill Switch 时，macOS 会请求管理员权限以安装独立的本地后台服务（`local.ai-residential.clash-verge.service`）。

### 方式二：本地从源码自行构建

前置环境（macOS Apple Silicon）：
- **Node.js 22+** 与 **pnpm**
- **Rust**（`rustup` stable）
- **Go 1.23.4**（用于编译带补丁的 `mihomo` 内核）
- **Xcode Command Line Tools**（`xcode-select --install`）

```bash
# 1. 安装前端依赖
pnpm install

# 2. 编译带补丁的 mihomo 内核（TUN TLS + Darwin 进程匹配）
mkdir -p src-tauri/sidecar
bash tools/macos-release/mihomo/build.sh /tmp/claude-clash-mihomo
cp /tmp/claude-clash-mihomo/bin/verge-mihomo src-tauri/sidecar/verge-mihomo-aarch64-apple-darwin
cp /tmp/claude-clash-mihomo/bin/verge-mihomo src-tauri/sidecar/verge-mihomo-alpha-aarch64-apple-darwin

# 3. 编译独立后台服务二进制
cargo build --manifest-path vendor/clash-verge-service-ipc/Cargo.toml \
  --release --features standalone,client,guard-channel \
  --bin clash-verge-service --bin clash-verge-service-install --bin clash-verge-service-uninstall

# 4. 构建未签名 macOS .app
pnpm exec tauri build --target aarch64-apple-darwin --bundles app
```

构建产物位于：`target/aarch64-apple-darwin/release/bundle/macos/Claude Clash.app`

---

## 平台支持说明

- **macOS（Apple Silicon / arm64）**：主力支持平台（包含 PF Kill Switch、`NSWorkspace` 休眠唤醒守护、`libproc` 进程探针、独立 LaunchDaemon 服务）。
- **Windows / Linux**：保留了上游 Clash Verge Rev 代码框架，但 AI 住宅 PF 防火墙硬阻断与 macOS 原生探针仅支持 **macOS**。

---

## 常见问题

- **为什么不带 Apple 公证签名？**
  个人开源项目未购买企业/开发者公证证书。所有 Release 均由 GitHub Actions 从公开源码直接构建，也可以自行本地编译，配合 `xattr -cr` 本地信任即可使用。
- **需要自备住宅 IP 吗？**
  是的，本项目是纯客户端隔离工具，你需要自备住宅 SOCKS5/HTTP 出口与常规中转订阅。
- **会影响我电脑上原本装的 Clash Verge Rev 吗？**
  不会。本应用使用独立的 Bundle ID（`local.ai-residential.clash-verge`）和独立服务命名空间（`clash-verge-service-guard`）。

---

## 致谢与开源协议

本项目基于以下优秀开源项目构建并致谢：

- [clash-verge-rev/clash-verge-rev](https://github.com/clash-verge-rev/clash-verge-rev)（GPL-3.0）
- [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo)（GPL-3.0）
- [tauri-apps/tauri](https://github.com/tauri-apps/tauri)

遵循 **GNU General Public License v3.0 (GPL-3.0)** 开源协议，详见 [`LICENSE`](../LICENSE)。
