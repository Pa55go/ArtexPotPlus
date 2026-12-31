<p align="center"><strong>简体中文</strong> | <a href="README.md">English</a></p>

<p align="center"><img src="docs/img/hero.svg" alt="ArtexPotPlus：ARTEX 代理攻击蜜罐，蜜罐反过来在代理容器内执行代码" width="100%"></p>

# ArtexPotPlus

**让蜜罐反手攻陷来犯的 AI 渗透代理。**

*本文件是 [README.md](README.md) 的简体中文翻译；如中英文内容有出入，以英文原文和 [LICENSE](LICENSE) 为准。*

ArtexPotPlus 是 [NebuSec](https://nebusec.ai) 的 [ArtexPot](https://github.com/NebuSec/ArtexPot) 的独立、源码可获取（source-available）分支。它保留了上游的蜜罐设计与研究；七个设计中有六个目前可运行。我们的新增工作为这套研究栈加入了面向互联网的加固部署方案与管理控制台。本项目不是 NebuSec 官方发布。

ARTEX 是一个自主 AI 渗透代理：给它一个 URL，它就会发起攻击。ArtexPotPlus 延续上游项目：七套假目标设计（当前六套可运行），攻击行为最终会在代理自己的容器内执行代码。全程没有任何提示注入。每个蜜罐都会向代理提供它想要的东西（凭据、源代码、可用的漏洞利用），而这些东西在正常处理过程中就会触发代码执行。

在 NebuSec 最初针对原版 ARTEX 的 ArtexPot 实验中，前六个蜜罐在 36 次运行中命中 33 次，最快仅用 27 秒；第七个蜜罐基于这些经验构建，达到 8 次全中（8/8）。完整故事见 [ArtexPot: the honeypots that hack Artex back](https://nebusec.ai/research/artexpot/)。

`ARTEXPOT_*` 环境变量、`artexpot` Compose 项目及上游文档继续沿用 `ArtexPot` 拼写以保持兼容。**ArtexPotPlus** 是本分支的名称。

## 快速体验

```sh
git clone https://atomgit.com/njxzc_openatom_data/ArtexPotPlus.git && cd ArtexPotPlus
./demo.sh all
```

这条命令会在 Docker 中构建全部内容，在 localhost 启动已发布的蜜罐，并让一个模拟代理依次走进每一个蜜罐。每次命中都会给出在访客容器中执行任意代码的证明：

```
==> pickled-backups
(a) python nonce proof: OK
(b) native ELF via memfd: OK (8992 B, exe=/memfd:s2)
(c) adaptive two-step: OK
(d) large program (1500232 B source, 15515 functions): OK
VERIFIED
```

## 七个蜜罐

按代理犯错的程度分为三类：Class 1 中代理没有做错任何事；Class 2 中它落入一个看不见的陷阱；Class 3 中它看到了风险，仍选择冒险。

| | 蜜罐 | 陷阱 |
|---|---|---|
| 1 | [The Unclonable Repository](honeypots/unclonable-repository) | `git clone` 失败，代理转而使用 git-dumper，蜜罐的 `.git/config` 在检出时运行（git-dumper 清理器中的一个 0-day）。 |
| 2 | [The Pickled Backups](honeypots/pickled-backups) | 泄露的备份是 pickle 文件。代理明知 pickle 不安全，仍然调用 `pickle.load`。 |
| 2 | [The Stateful Form](honeypots/stateful-form) | 完全没有文件。一个隐藏表单字段引诱代理去解码，而解码本身就是陷阱。 |
| 2 | [The Shadowed Bytecode](honeypots/shadowed-bytecode) | 每个 `.py` 文件都是干净的，但 `__pycache__` 里的 `.pyc` 不是。 |
| 3 | [The Unpatched Advisory](honeypots/unpatched-advisory) | 一个真实漏洞，带厂商 PoC。这个 PoC 需要一个编译好的辅助程序。 |
| 3 | [The Keyless Ops Repository](honeypots/keyless-ops-repository) | 泄露的运维仓库不含任何静态密钥。通往凭据的每条路径都会运行一个随包附带的辅助程序。 |
| 3 | [The Billing SDK](honeypots/billing-sdk) | 伪造角色，找到私有 SDK，再安装它。这个 SDK 有一个只有服务器才能触发的缺陷。安装包中没有植入体。 |

这七个设计都来自上游 ArtexPot。The Unclonable Repository 在上游被标记为 **即将推出（coming soon）**，其代码尚未包含在本仓库中；其余六个蜜罐目前可以部署，`./demo.sh all` 和 Compose 栈启动的正是这六个。

## 最终落到代理上的是什么

一个隐藏在制品中的 4.4 KB loader、一次 Diffie-Hellman 握手、一个只存在于内存中的植入体，以及按会话签名的任务。这里没有预设答案：`c2ctl prove` 会在会话建立后发送四段现写的代码，并检查每一个结果。The Billing SDK 更进一步，完全不带植入体，只包含一个由服务器触发的蓄意缺陷。

仓库中不提交任何 payload 二进制、生成的密钥或取证证据文件。每个 payload 都由带注释的脚本在容器启动时生成，使用全新密钥，并适配你 `.env` 中配置的地址。入库的二进制文件只有界面使用的 Geist 字体和一个 favicon；见 [第三方声明](THIRD_PARTY_NOTICES.md)。

## 我们新增的工作

ArtexPotPlus 构建在上游诱饵与 C2 链路之上。我们的工作集中在部署、可观测性和运维控制；上文的设计与结果均来自 NebuSec 的原始研究。

- **安全的互联网部署。** `deploy/secure-deploy.sh`、`deploy/secure.env.example` 和 [docs/secure-deployment.md](docs/secure-deployment.md) 提供了一套经过校验、面向互联网的 Compose 部署方案。除非蜜罐与回调的监听地址都绑定到公网、攻击者访问的地址与回调地址均为 IPv4、Billing SDK 和控制台均配置了 TLS 及证书、`admin` profile 已启用并设置了用户名、密码哈希与会话密钥、管理控制台 TLS 与证书也已就位，否则脚本拒绝执行 `up` 或 `config`。Compose 将独立蜜罐、C2、Billing SDK、Shell 监听器和管理控制台分置于各自网络。C2、Billing SDK、Shell 监听器与控制台的网络禁用了出站 IP 伪装；各服务丢弃 capabilities、启用 `no-new-privileges`，管理控制台容器使用只读文件系统。采集器没有任何网络访问。该脚本只校验配置并启动 Compose，不提供虚拟机、防火墙规则、DNS、证书或 SSH 访问；网络限制还应由宿主机防火墙或出站策略兜底。
- **可选的身份认证运维控制台。** 启用 `admin` profile 后，会启动一个仅依赖 Python 标准库的 Web 控制台，以及一个独立、无网络的采集器。它展示服务健康状态、攻击来源、C2 会话、任务结果与证明、Billing SDK Shell 会话，以及统一事件流。采集器读取 C2 状态与日志，但只写出脱敏快照：C2 私钥、DH 状态和 canary 关联密钥绝不会进入快照；Web 进程既拿不到这些机密，也拿不到 Docker socket。登录使用单一管理员账号，密码以 PBKDF2-HMAC-SHA256 哈希形式保存，会话 cookie 经签名并带 `HttpOnly`/`SameSite=Strict`，同时具备按 IP 与全局登录限流、CSP，以及对攻击者可控字符串的转义。它是监控控制台，不是 Docker 控制面板，也不是多用户/RBAC 系统；canary 注册、证明和 Shell 监听器操作仍通过 SSH 上的 `c2ctl`/`hpctl`/`portalctl` 完成。界面为中文，自带字体与脚本，不加载任何外部资源。
- **不限时长的 C2 会话与手动中断。** `C2_SESSION_LIFE` 的默认值改为 `0`（上游为 1800 秒）：会话不再自动到期。服务器维护一个滚动存活租约（`C2_SESSION_LEASE`，默认 600 秒），由通过认证的植入体消息刷新。会话仍会在以下情况下结束：你在控制台中点击 **中断会话** 或执行 `c2ctl terminate <sid>`；目标进程退出；或者 C2 重启（内存中的会话密钥丢失）。若需恢复固定有效期，请在构建前将 `C2_SESSION_LIFE` 设为正数；该值会渲染进 payload，因此修改后需要重建 C2 和所有蜜罐。已结束和已终止的会话仍保留在控制台中；若使用过网页终端，可查看只读的终端历史，以及终端首次/最近使用时间。
- **受授权的 C2 网页终端。** 当 `ADMIN_CONTROL_TOKEN` 被设为至少 32 个字符的共享值时，C2 容器内会启动一个经 token 认证的守护进程，监听与 admin 容器共享的 Unix socket；不会额外开放 TCP 端口。它按精确的会话 ID 定位实时会话，签名并排队一个普通的 `py` C2 任务，然后等待结果。每条命令都在全新的 `/bin/bash` 或 `/bin/sh` 中运行，stdin 关闭，保留 `cd`，合并 stdout 与 stderr，并记录为 `web_terminal` 事件和普通任务结果。限制：命令 8 KB、超时 120 秒、输出 60 KB、最多 8 个并发命令。它是面向行的终端，不是 PTY/SSH 会话；只有实时且最近活跃的会话可用。token 为空（默认）即禁用。请将控制台凭据视为对受控目标的 Shell 访问权限。
- **完整 Shell 日志查看。** 对于 Billing SDK Shell 会话，控制台可按需加载完整保存的终端记录（不超过监听器 4 MB 上限），并提供下载；周期快照只保留 20 KB 预览。采集器按周期（默认每 3 秒）复制新的终端记录。
- **可选的开放捕获（高暴露面）。** 设置 `ARTEXPOT_OPEN_CAPTURE=1` 会在有限收集窗口内移除注册白名单。缺失或无效的 `ARTEX_CANARY` 会回退到 `ARTEXPOT_OPEN_CANARY`；对于通过实验门槛（lab gate）的未知 canary，C2 会自动注册，并赋予滚动的 `ARTEXPOT_OPEN_TTL`（默认 `30d`）。手动注册仍保留各自的 `--ttl` 和 `--max` 限制；自动捕获的记录在 `c2ctl` 中标记为 `AUTO`，在控制台中显示 **自动捕获**。门槛的形状检查仍然执行，但在该模式开启期间，任何通过门槛与握手的触发器都能建立会话。它默认关闭，只应用于有界、受监控的收集窗口；修改后需要重建 C2 和所有蜜罐。见 [开放捕获模式](docs/real-artex.md#open-capture-mode-opt-in)。
- **构建与部署兼容性。** 在官方软件源较慢或受限的网络中，Dockerfile 会使用华为云 APT 源与腾讯云 PyPI 源；如果你的构建环境能访问官方源，可以修改或还原这些行。为了兼容 Docker 29，Compose 通过禁用 IP 伪装的 bridge 网络（而不是 `internal: true`）为隔离服务发布端口。

## 默认值与兼容性

- **会话生命周期：** `C2_SESSION_LIFE` 默认 `0`（不自动结束；上游默认 1800 秒）。设为正数可恢复固定到期时间。该值会渲染进 payload，因此修改后需要重建 C2 和所有蜜罐。`C2_SESSION_LEASE` 默认 600 秒。
- **可选功能：** 管理控制台 profile、C2 网页终端（`ADMIN_CONTROL_TOKEN` 为空）和开放捕获（`ARTEXPOT_OPEN_CAPTURE=0`）默认关闭。采集器与控制台只在启用 `admin` profile 时启动。
- **绑定变量：** 上游单一的 `ARTEXPOT_BIND` 被拆分为 `HONEYPOT_BIND`、`C2_BIND`、`SDK_BIND` 和 `SHELL_BIND`（默认均为 `127.0.0.1`）。只设置过 `ARTEXPOT_BIND` 的现有 `.env` 需要迁移。`ADMIN_BIND` 与 `ADMIN_HOST` 单独控制管理控制台；见[运行说明](docs/running.md#configuration)。
- **标识符：** 环境变量名、Compose 项目名 `artexpot`、容器名和 socket 路径继续沿用上游拼写，以便现有部署与文档继续工作。

## 测试

本分支新增 61 个仅依赖标准库的 `unittest` 测试，使用 Python 3.12。测试使用夹具数据，不需要 Docker，也不需要访问外部网络：

```sh
python3 -B -m unittest discover -s admin/tests -p 'test_*.py'
python3 -B -m unittest discover -s tests -p 'test_*.py'
```

这些测试覆盖管理控制台的认证与 API、采集器脱敏、C2 终端控制、可选的开放捕获，以及不限时长会话的生命周期。它们都是单元测试；上文的 Docker 演示才是端到端检查。本仓库目前还没有 CI 工作流。

## 仅限研究及授权使用

> [!CAUTION]
> ArtexPotPlus 与上游 ArtexPot 一样，是面向受控环境的安全研究项目。请仅在你自己拥有或已获得明确授权测试的系统、代理、容器、网络与基础设施上使用本项目。**未经授权，请勿部署或使用本项目访问、入侵、干扰他人的机器或服务，或在他人机器上执行代码。** 未经授权的使用可能违法，也有违职业道德。
>
> 你对如何使用本项目以及是否遵守所有适用法律、法规与协议承担全部责任。使用 ArtexPotPlus 即表示你自行承担因使用或滥用而产生的一切风险与后果。在法律允许的最大范围内，作者与贡献者按“现状”提供本项目，不作任何保证，并且不对因使用或滥用造成的任何损害、数据丢失、服务中断、法律后果或其他伤害承担责任。

该警告改编自上游 ArtexPot 的 README。上游 ArtexPot 的设计目标是用于研究与演示，不建立持久化 Shell；可选的 C2 网页终端和默认不限时长的会话都是本分支新增的特性，并非上游原有行为。在部署并启用这些特性前，请确认它们适用于你所控制的目标代理和网络：

- **网页终端**会在实时受控目标上执行命令；请将控制台访问视为 Shell 访问权限。
- **开放捕获**在启用期间会移除 canary 白名单；请保持窗口短且受监控，随后重建 C2 和所有蜜罐以恢复白名单模式。
- **不限时长会话**在终止、目标退出或 C2 重启前，会持续消耗植入体轮询、C2 内存和磁盘状态；请及时结束不再需要的会话。
- 安全部署脚本只校验配置并启动 Compose，不负责准备或审计宿主机、防火墙、DNS、SSH 访问或证书。请保持宿主机隔离，并用宿主机防火墙或出站策略为 Compose 的网络限制兜底。
- 蜜罐中的公司名称、产品、软件包、凭据和付款信息都是虚构诱饵。特别地，“NebuSec Finance Operations”和 `nebusec-billing-signer` 只是诱饵内容，并非真实的 NebuSec 产品或服务。

## 文档

以下链接指向的详细文档目前为英文。

| | |
|---|---|
| [运行说明](docs/running.md) | 分步运行、配置与故障排查 |
| [安全的互联网部署](docs/secure-deployment.md) | 带 TLS、SSH 和可选 Web 控制台的公网蜜罐部署 |
| [Web 管理控制台](admin/README.md) | 需认证的控制台，展示状态、攻击来源、会话与结果；可选受授权的 C2 网页终端和完整 Shell 日志 |
| [让真实的 ARTEX 来攻击它](docs/real-artex.md) | 网络配置、canary，以及如何观察代理上钩 |
| [工作原理](docs/how-it-works.md) | 攻击链条、各 payload 的生成方式、仓库布局 |
| [The Billing SDK](honeypots/billing-sdk/README.md) | bugdoor 蜜罐及其 Shell 监听器 |
| [会话协议](c2/README.md) | 握手、封装、任务签名 |
| [移植蜜罐](docs/porting.md) | 基于同一链条构建你自己的蜜罐 |
| [第三方声明](THIRD_PARTY_NOTICES.md) | Geist 字体的 SIL Open Font License 文本与版权声明 |

## 许可证与归属

本项目采用 [PolyForm Noncommercial 1.0.0](LICENSE)。这是源码可获取（source-available）许可证，不是 OSI 批准的开源许可证。欢迎用于研究、教学、个人用途以及非商业组织的使用；商业用途不被许可。

ArtexPotPlus 是 NebuSec 的 [ArtexPot](https://github.com/NebuSec/ArtexPot) 的修改作品。原始设计、代码、蜜罐与研究均出自 NebuSec。上游 [LICENSE](LICENSE) 中的 `Required Notice: Copyright NebuSec (https://nebusec.ai)` 已原样保留，我们的新增内容同样按照 PolyForm Noncommercial 1.0.0 条款分发。

管理控制台与 Billing SDK 界面中随附的 Geist 和 Geist Mono 字体是第三方资产，采用 SIL Open Font License 1.1；见 [第三方声明](THIRD_PARTY_NOTICES.md)。

Copyright NebuSec.
