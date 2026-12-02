# NGINX CVE 复现与研究合集

本仓库汇总 5 个 NGINX 相关 CVE 的技术分析、Docker 复现环境、PoC/EXP、调试脚本与既有证据。每个 CVE 独立成目录，复现材料统一位于其 `harness/` 下，`README.md` 提供入口，`Writeup.md` 提供完整分析。

> **使用边界**：仅用于本地容器、CTF、防御研究或明确授权的安全测试。部分内容会造成拒绝服务、worker 崩溃、大量网络流量或目标内命令执行，禁止用于未授权目标。
>
> **验证边界**：复现状态沿用各原项目的研究记录。本次整合调整目录和文档，不代表已在当前环境重新运行所有 PoC/EXP。

## CVE 总览

| CVE | 别名 / 漏洞类型 | 主要影响 | 仓库中的复现状态 |
|---|---|---|---|
| [CVE-2026-123007](CVE-2026-123007/) | NGINX HTTP/2 流控记账下绕；WINDOW_UPDATE RCE | 信息泄漏、堆破坏、DoS，特定构建上 RCE | 完整链已归档；仅适配 golden profile，单次尝试约 119.02 GiB 应用明文 |
| [CVE-2026-123633](CVE-2026-123633/) | NGINX HTTP/2 reusable connection UAF | 连接生命周期错误、UAF，潜在 DoS/RCE | **部分复现**；前置机制成立，稳定 UAF 与 RCE 未完成 |
| [CVE-2026-132779](CVE-2026-132779/) | TLS 1.3 early data CPU exhaustion | 单 worker CPU 耗尽、可用性降低 | 已完成；调试构建与官方镜像均有记录 |
| [CVE-2026-42533](CVE-2026-42533/) | two-pass capture clobbering（两遍捕获覆盖） | 预认证堆溢出、信息泄漏、DoS；stream 变体 RCE | HTTP 原语与 stream RCE 已归档；RCE 依赖固定构建及堆风水 |
| [CVE-2026-42945](CVE-2026-42945/) | **NGINX Rift**；rewrite 堆缓冲区溢出 | 预认证堆溢出，固定实验环境下 RCE | 提供完整 PoC；依赖特定配置、堆布局并关闭 ASLR |

没有统一公开别名的条目使用描述性名称，不将描述性名称误认为官方命名。

## 影响范围、修复与前置条件

### [CVE-2026-123007](CVE-2026-123007/README.md)

- **影响范围**：HTTP/2 自 NGINX 1.9.5 引入；本环境验证 1.31.8。stable 1.30.7、mainline 1.31.9 修复；NGINX Plus 对应 37.0.8.1 / 37.3.0.1。
- **前置条件**：TLS 监听并启用 HTTP/2，无需认证；完整 RCE 还依赖指定 NGINX/libc 哈希、结构体偏移、堆布局和 memcpy 行为。
- **注意事项**：默认配置可进入漏洞路径，但现有 EXP 不是跨构建通用工具；高流量，首次验证建议 `--retries 1`。
- **材料**：[Writeup](CVE-2026-123007/Writeup.md) · [harness](CVE-2026-123007/harness/)

### [CVE-2026-123633](CVE-2026-123633/README.md)

- **影响范围**：缺陷自 1.19.7 引入；本环境验证 1.31.8。stable 1.30.7、mainline 1.31.9 修复；NGINX Plus 对应 37.0.8.1 / 37.3.0.1。
- **前置条件**：启用 HTTP/2，存在反向代理和在途 upstream 请求，worker 连接槽紧张并触发 drain；还需特定 HEADERS 半帧切点。
- **注意事项**：UAF 兑现依赖堆状态与时序；不得把阶段 1–5 PASS 或客户端退出码当作 RCE 证据。
- **材料**：[Writeup](CVE-2026-123633/Writeup.md) · [harness](CVE-2026-123633/harness/) · [早期联合实验报告](CVE-2026-123633/harness/legacy-lab/README.md)

### [CVE-2026-132779](CVE-2026-132779/README.md)

- **影响范围**：NGINX 1.21.4 起，stable 1.30.7 及此前版本、mainline 1.31.9 及此前版本；1.30.8 / 1.31.10 修复。NGINX Plus 修复版本为 37.3.1.1 / 37.0.9.1。
- **前置条件**：TLS 1.3 + `ssl_early_data on`；0-RTT 中包含完整请求，响应大于 `ssl_buffer_size`（通常 16 KiB）；按记录顺序发送 EndOfEarlyData 并扣住客户端 Finished。
- **注意事项**：默认 `ssl_early_data off` 不受影响；该问题是 CPU/可用性影响，不是 RCE。
- **材料**：[Writeup](CVE-2026-132779/Writeup.md) · [harness](CVE-2026-132779/harness/)

### [CVE-2026-42533](CVE-2026-42533/README.md)

- **影响范围**：NGINX 0.9.6–1.30.3、mainline 1.31.2 及此前版本；1.30.4 / 1.31.3 修复；NGINX Plus R36 P7 修复。
- **前置条件**：HTTP 面需要正则 `location`、正则 `map` 与复杂值求值组合；stream 面使用 `ssl_preread`、SNI 和正则 `map`。均无需认证，但默认配置不一定满足触发条件。
- **注意事项**：HTTP 与 stream 是同一根因的不同触发面；完整 RCE 材料属于 stream 变体，且偏移 pinned 到 Ubuntu jammy、glibc 2.35 和指定 nginx 1.31.1 构建。
- **材料**：[Writeup](CVE-2026-42533/Writeup.md) · [harness](CVE-2026-42533/harness/)

### [CVE-2026-42945](CVE-2026-42945/README.md)

- **影响范围**：NGINX Open Source 0.6.27–1.30.0；1.30.1 / 1.31.0 修复。NGINX Plus R32–R36 受影响，修复于 R36 P4 / R35 P2 / R32 P6；其他 F5 产品范围见 CVE 内 README。
- **前置条件**：正则 `rewrite` 的替换串包含 `?`，随后的 `set` 引用 `$1` 等捕获组，请求 URI 含可转义字符并满足相应 URI 状态；无需认证。
- **注意事项**：现有 RCE PoC 使用跨请求堆风水与 POST 堆喷射，实验环境通过 `setarch -R` 关闭 ASLR，不能视为通用一键 EXP。
- **材料**：[Writeup](CVE-2026-42945/Writeup.md) · [harness](CVE-2026-42945/harness/)

## 仓库结构

```text
NGINX/
├── README.md
├── CVE-2026-123007/
│   ├── README.md
│   ├── Writeup.md
│   └── harness/             # Dockerfile、EXP、profile、证据与调试工具
├── CVE-2026-123633/
│   ├── README.md
│   ├── Writeup.md
│   └── harness/             # EXP、历史 PoC 与早期联合 HTTP/2 实验环境
├── CVE-2026-132779/
│   ├── README.md
│   ├── Writeup.md
│   └── harness/             # Dockerfile、C PoC、验证脚本、源码与证据
├── CVE-2026-42533/
│   ├── README.md
│   ├── Writeup.md
│   └── harness/             # HTTP、HTTP 移植研究、debug 与 stream RCE 环境
└── CVE-2026-42945/
    ├── README.md
    ├── Writeup.md
    └── harness/             # Dockerfile、Compose 环境与 RCE PoC
```

## 通用使用方式

```bash
git clone https://github.com/Captain-AI-Hub/NGINX.git
cd NGINX
```

随后进入目标 CVE 的 README，按其说明进入 `harness/` 或更深的变体目录。常见依赖包括 Linux x86-64、Docker、Docker Compose、Python 3、bash；部分项目还需要 C 编译器、OpenSSL 开发文件、gdb/pwndbg 或 Python 虚拟环境。构建镜像与安装依赖通常需要网络。

不要从仓库根目录直接猜测运行命令：不同 CVE 的端口、构建约束、资源消耗和成功判据不同，必须先阅读对应文档。

## 来源与归属

- `CVE-2026-42533/`：整合自 `Captain-AI-Hub/CVE-2026-42533`，源提交 `37f1ceee07691322706c0246c46149bf86998678`；stream RCE 技术归属见目录内声明。
- `CVE-2026-42945/`：整合自 `Captain-AI-Hub/CVE-2026-42945`，源提交 `8bbe089218a1fd44b4751ca71dab103d75311c52`；原始研究与 PoC 归属 depthfirst。
- `CVE-2026-123007/`：既有材料来自 `CaptainAI-Labs/CVE-2026-123007`，整理时源提交为 `f22ff9a`。
- `CVE-2026-123633/`、`CVE-2026-132779/`：保留本目录既有研究、实验记录和归属说明。

各目录中的外部研究链接、厂商公告与利用归属声明是判断技术来源和复现边界的重要依据。
