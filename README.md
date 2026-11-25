# Zero-Mudi7

GL.iNet **GL-E5800（Mudi 7）** 5G 随身路由器的运维参考与设备补丁仓库。

## 通用参考（`docs/`）

- [`docs/sms.md`](docs/sms.md) — 短信收发、编码解码与 `EF_MSISDN` 写入
- [`docs/sim-switching.md`](docs/sim-switching.md) — DSDS 双卡状态巡检与 SIM 1/2 切换
- [`docs/cellular-qos.md`](docs/cellular-qos.md) — 运营商 QCI/5QI、QFI 与会话 AMBR 查询
- [`docs/traffic-stats.md`](docs/traffic-stats.md) — 蜂窝、客户端、网口与 DPI 流量统计查询
- [`docs/tailscale.md`](docs/tailscale.md) — Tailscale 来源巡检、官方静态二进制升级与回滚
- [`docs/patches.md`](docs/patches.md) — 补丁通用校验流程与目录索引

## 容器化控制台（`dashboard/`）

- [`dashboard/README.md`](dashboard/README.md) — Mudi 7 Home Lab 控制台（双卡蜂窝/QoS/CA 监控、多路径 SSH 连接器、双卡短信中心与 Cloudflare 风格短信自动化引擎）

## 设备补丁（`patches/`）

每个补丁独立成目录，包含修改背景、基线校验值、补丁文件及应用/回滚说明：

- [`patches/sms-email-forward-format/`](patches/sms-email-forward-format/README.md) — 短信邮件转发纯文本排版与卡槽标识
- [`patches/webui-sms-detail-newlines/`](patches/webui-sms-detail-newlines/README.md) — WebUI 短信详情页多行换行修复

> 面向 AI Agent 的入口为 [`AGENTS.md`](AGENTS.md)（[`CLAUDE.md`](CLAUDE.md) 直接引用该文件）。所有操作均应先巡检目标设备真实状态与文件基线，再执行变更。
